<?php

use MaxMind\Exception\InvalidInputException;

App::uses('AppModel', 'Model');
App::uses('RandomTool', 'Tools');
App::uses('SharingGroup', 'Model');
App::uses('TmpFileTool', 'Tools');
App::uses('AttributeValidationTool', 'Tools');
App::uses('DecompressTool', 'Tools');
App::uses('FeedOverlap', 'Tools');
App::uses('GatheringFeedTool', 'Tools');

class Feed extends AppModel
{
    // Disk workspaces contain feed files, never a full feed in PHP memory.
    private $gatheringWorkspaces = [];
    private $gatheringUser;
    private $gatheringImportCounts;

    public function beforeValidate($options = array())
    {
        if ($this->isGatheringFeed($this->data)) {
            try {
                $settings = GatheringFeedTool::settings($this->data['Feed']['settings'] ?? []);
                $this->data['Feed']['url'] = 'misp-modules://' . $settings['module'];
                $this->data['Feed']['source_format'] = 'misp';
                $this->data['Feed']['delete_local_file'] = 0;
                if (!empty($this->data['Feed']['caching_enabled'])) {
                    throw new InvalidArgumentException('Gathering feeds currently support import and preview only; disable feed caching.');
                }
            } catch (InvalidArgumentException $e) {
                $this->invalidate('settings', $e->getMessage());
                return false;
            }
        }
        return parent::beforeValidate($options);
    }

    public $actsAs = array(
        'AuditLog',
        'SysLogLogable.SysLogLogable' => array(
            'change' => 'full'
        ),
        'Trim',
        'Containable'
    );

    public $belongsTo = array(
        'SharingGroup' => array(
            'className' => 'SharingGroup',
            'foreignKey' => 'sharing_group_id',
        ),
        'Tag' => array(
            'className' => 'Tag',
            'foreignKey' => 'tag_id',
        ),
        'Orgc' => array(
            'className' => 'Organisation',
            'foreignKey' => 'orgc_id'
        )
    );

    public $validate = array(
        'url' => array( // TODO add extra validation to refuse multiple time the same url from the same org
            'rule' => array('urlOrExistingFilepath')
        ),
        'provider' => 'valueNotEmpty',
        'name' => [
            'rule' => 'valueNotEmpty',
            'required' => true,
        ],
        'event_id' => array(
            'rule' => array('numeric'),
            'message' => 'Please enter a numeric event ID or leave this field blank.',
        ),
        'input_source' => array(
            'rule' => 'validateInputSource',
            'message' => ''
        )
    );

    // currently we only have an internal name and a display name, but later on we can expand this with versions, default settings, etc
    public $feed_types = array(
        'misp' => array(
            'name' => 'MISP Feed'
        ),
        'freetext' => array(
            'name' => 'Freetext Parsed Feed'
        ),
        'csv' => array(
            'name' => 'Simple CSV Parsed Feed'
        )
    );

    const DEFAULT_FEED_PULL_RULES = [
        'tags' => [
            "OR" => [],
            "NOT" => [],
        ],
        'orgs' => [
            "OR" => [],
            "NOT" => [],
        ],
        'url_params' => ''
    ];

    const SUPPORTED_URL_PARAM_FILTERS = [
        'timestamp',
        'publish_timestamp',
    ];

    const CACHE_DIR = APP . 'tmp' . DS . 'cache' . DS . 'feeds' . DS;

    /*
     *  Cleanup of empty belongsTo relationships
     */
    public function afterFind($results, $primary = false)
    {
        foreach ($results as $k => $result) {
            if (isset($result['SharingGroup']) && empty($result['SharingGroup']['id'])) {
                unset($results[$k]['SharingGroup']);
            }
            if (isset($result['Tag']) && empty($result['Tag']['id'])) {
                unset($results[$k]['Tag']);
            }
            if (isset($result['Orgc']) && empty($result['Orgc']['id'])) {
                unset($results[$k]['Orgc']);
            }
        }
        return $results;
    }

    public function afterSave($created, $options = array())
    {
        if (!$created) {
            $this->cleanFileCache($this->data['Feed']['id']);
        }
    }

    public function validateInputSource($fields)
    {
        if (!empty($this->data['Feed']['input_source'])) {
            $localAllowed = empty(Configure::read('Security.disable_local_feed_access'));
            $validOptions = array('network', 'misp-modules');
            if ($localAllowed) {
                $validOptions[] = 'local';
            }
            if (!in_array($this->data['Feed']['input_source'], $validOptions)) {
                return __(
                    'Invalid input source. The only valid options are %s. %s',
                    implode(', ', $validOptions),
                    (!$localAllowed && $this->data['Feed']['input_source'] === 'local') ?
                        __('Security.disable_local_feed_access is currently enabled, local feeds are thereby not allowed.') :
                        ''
                );
            }
        }
        return true;
    }

    public function urlOrExistingFilepath($fields)
    {
        if ($this->isGatheringFeed($this->data)) {
            return true; // The module and its parameters are validated by beforeValidate().
        }
        if ($this->isFeedLocal($this->data)) {
            $path = mb_ereg_replace("/\:\/\//", '', $this->data['Feed']['url']);
            if ($this->data['Feed']['source_format'] == 'misp') {
                if (!is_dir($path)) {
                    return 'For MISP type local feeds, please specify the containing directory.';
                }
            } else {
                if (!file_exists($path)) {
                    return 'Invalid path or file not found. Make sure that the path points to an existing file that is readable and watch out for typos.';
                }
            }
        } else {
            if (!filter_var($this->data['Feed']['url'], FILTER_VALIDATE_URL)) {
                return false;
            }
        }
        return true;
    }

    public function getFeedTypesOptions()
    {
        $result = array();
        foreach ($this->feed_types as $key => $value) {
            $result[$key] = $value['name'];
        }
        return $result;
    }

    private function checkEventAgainstRules(array $event, array $rules): bool
    {
        $tags = [];
        if (!empty($event['Tag'])) {
            $tags = Hash::extract($event, 'Tag.{n}.name');
        }

        // Check the tag rules
        if (!empty($rules['tags']['OR'])) {
            if (empty(array_intersect($rules['tags']['OR'], $tags))) {
                return false;
            }
        }
        if (!empty($rules['tags']['NOT'])) {
            if (!empty(array_intersect($rules['tags']['NOT'], $tags))) {
                return false;
            }
        }

        // check the org rules
        if (!empty($rules['orgs']['OR'])) {
            if (!in_array($event['Orgc']['uuid'], $rules['orgs']['OR']) && !in_array($event['Orgc']['name'], $rules['orgs']['OR'])) {
                return false;
            }
        }

        if (!empty($rules['orgs']['NOT'])) {
            if (in_array($event['Orgc']['uuid'], $rules['orgs']['NOT']) || in_array($event['Orgc']['name'], $rules['orgs']['NOT'])) {
                return false;
            }
        }

        //check misc rules
        $url_params = empty($rules['url_params']) ? null : json_decode($rules['url_params'], true);
        if ($url_params) {
            if (isset($url_params['timestamp'])) {
                $timestamp = $this->resolveTimeDelta($url_params['timestamp']);
                if ($event['timestamp'] < $timestamp) {
                    return false;
                }
            }
        }
        return true;
    }

    /**
     * Gets the event UUIDs from the feed by ID
     * Returns an array with the UUIDs of events that are new or that need updating.
     *
     * @param array $feed
     * @param HttpSocket|null $HttpSocket
     * @return array
     * @throws Exception
     */
    public function getNewEventUuids($feed, ?HttpSocket $HttpSocket = null)
    {
        $manifest = $this->sourceManifest($feed, $HttpSocket);
        $this->Event = ClassRegistry::init('Event');
        $rules = json_decode($feed['Feed']['rules'], true);
        if ($rules != NULL) {
            foreach ($manifest as $k => $event) {
                if (!$this->checkEventAgainstRules($event, $rules)) {
                    unset($manifest[$k]);
                }
            }
        }
        $events = $this->Event->find('all', array(
            'conditions' => array(
                'Event.uuid' => array_keys($manifest),
            ),
            'recursive' => -1,
            'fields' => array('Event.uuid', 'Event.timestamp')
        ));
        $result = array('add' => array(), 'edit' => array());
        foreach ($events as $event) {
            $eventUuid = $event['Event']['uuid'];
            if ($event['Event']['timestamp'] < $manifest[$eventUuid]['timestamp']) {
                $result['edit'][] = $eventUuid;
            } else {
                $this->__cleanupFile($feed, '/' . $eventUuid . '.json');
            }
            unset($manifest[$eventUuid]);
        }
        // Rest events in manifest don't exist, they will be added
        $result['add'] = array_keys($manifest);
        return $result;
    }

    /**
     * @param array $feed
     * @param HttpSocket|null $HttpSocket Null can be for local feed
     * @return Generator<string>
     * @throws Exception
     */
    public function getCache(array $feed, ?HttpSocket $HttpSocket = null)
    {
        $uri = $feed['Feed']['url'] . '/hashes.csv';
        $data = $this->feedGetUri($feed, $uri, $HttpSocket);

        if (empty($data)) {
            throw new Exception("File '$uri' with hashes for cache filling is empty.");
        }

        // CSV file can be pretty big to do operations in memory, so we save content to temp and iterate line by line.
        $tmpFile = new TmpFileTool();
        $tmpFile->write(trim($data));
        unset($data);

        return $tmpFile->intoParsedCsv();
    }

    /**
     * @param array $feed
     * @param HttpSocket|null $HttpSocket Null can be for local feed
     * @return array
     * @throws Exception
     */
    private function downloadManifest($feed, ?HttpSocket $HttpSocket = null)
    {
        $manifestUrl = $feed['Feed']['url'] . '/manifest.json';
        $data = $this->feedGetUri($feed, $manifestUrl, $HttpSocket);

        try {
            return JsonTool::decodeArray($data);
        } catch (Exception $e) {
            throw new Exception("Could not parse '$manifestUrl' manifest JSON", 0, $e);
        }
    }

    /**
     * @param int $feedId
     */
    private function cleanFileCache($feedId)
    {
        $cacheFiles = [
            "misp_feed_{$feedId}_manifest.cache.gz",
            "misp_feed_{$feedId}_manifest.cache",
            "misp_feed_{$feedId}_manifest.etag",
            "misp_feed_$feedId.cache.gz",
            "misp_feed_$feedId.cache", // old file name
            "misp_feed_$feedId.etag",
        ];
        foreach ($cacheFiles as $fileName) {
            FileAccessTool::deleteFileIfExists(self::CACHE_DIR . $fileName);
        }
    }

    /**
     * Get remote manifest for feed with etag checking.
     * @param array $feed
     * @param HttpSocketExtended $HttpSocket
     * @return array
     * @throws HttpSocketHttpException
     * @throws JsonException
     */
    private function getRemoteManifest(array $feed, HttpSocketExtended $HttpSocket)
    {
        $feedCache = self::CACHE_DIR . 'misp_feed_' . (int)$feed['Feed']['id'] . '_manifest.cache.gz';
        $feedCacheEtag = self::CACHE_DIR . 'misp_feed_' . (int)$feed['Feed']['id'] . '_manifest.etag';

        $etag = null;
        if (file_exists($feedCache) && file_exists($feedCacheEtag)) {
            $etag = file_get_contents($feedCacheEtag);
        }

        $manifestUrl = $feed['Feed']['url'] . '/manifest.json';

        try {
            $response = $this->feedGetUriRemote($feed, $manifestUrl, $HttpSocket, $etag);
        } catch (HttpSocketHttpException $e) {
            if ($e->getCode() === 304) { // not modified
                try {
                    return JsonTool::decodeArray(FileAccessTool::readCompressedFile($feedCache));
                } catch (Exception $e) {
                    return $this->feedGetUriRemote($feed, $manifestUrl, $HttpSocket)->json(); // cache file is not readable, fetch without etag
                }
            } else {
                throw $e;
            }
        }

        if ($response->getHeader('etag')) {
            try {
                FileAccessTool::writeCompressedFile($feedCache, $response->body);
                FileAccessTool::writeToFile($feedCacheEtag, $response->getHeader('etag'));
            } catch (Exception $e) {
                FileAccessTool::deleteFileIfExists($feedCacheEtag);
                $this->logException("Could not save file `$feedCache` to cache.", $e, LOG_NOTICE);
            }
        } else {
            FileAccessTool::deleteFileIfExists($feedCacheEtag);
        }

        return $response->json();
    }

    /**
     * @param array $feed
     * @param HttpSocket|null $HttpSocket Null can be for local feed
     * @return array
     * @throws Exception
     */
    public function getManifest(array $feed, ?HttpSocket $HttpSocket = null)
    {
        $events = $this->sourceManifest($feed, $HttpSocket);
        $events = $this->__filterEventsIndex($events, $feed);
        return $events;
    }

    /**
     * What the Pivot Explorer's event card draws for these events of a MISP
     * feed, from the manifest copy the instance already holds: a local feed's
     * own file, or a remote feed's cached manifest. Nothing is requested, so a
     * remote feed without a cached manifest answers with no events.
     *
     * @param array $user
     * @param array $feed
     * @param array $uuids
     * @return array keyed by event uuid
     */
    public function manifestEventCards(array $user, array $feed, array $uuids)
    {
        if ($feed['Feed']['source_format'] !== 'misp' || empty($uuids)) {
            return [];
        }
        try {
            if ($this->isFeedLocal($feed)) {
                $manifest = $this->downloadManifest($feed);
            } else {
                $path = self::CACHE_DIR . 'misp_feed_' . (int)$feed['Feed']['id'] . '_manifest.cache.gz';
                if (!file_exists($path)) {
                    return [];
                }
                $manifest = JsonTool::decodeArray(FileAccessTool::readCompressedFile($path));
            }
        } catch (Exception $e) {
            $this->logException("Could not read the manifest of feed {$feed['Feed']['id']}.", $e, LOG_NOTICE);
            return [];
        }

        $cards = [];
        $galaxyTags = [];
        foreach (array_unique($uuids) as $uuid) {
            if (!isset($manifest[$uuid]) || !is_array($manifest[$uuid])) {
                continue;
            }
            $event = $manifest[$uuid];
            $orgc = $event['Orgc'] ?? $event['orgc'] ?? [];
            $tags = [];
            foreach ($event['Tag'] ?? [] as $tag) {
                if (empty($tag['name'])) {
                    continue;
                }
                $tags[] = ['name' => $tag['name'], 'colour' => $tag['colour'] ?? null];
                if (str_starts_with($tag['name'], 'misp-galaxy:')) {
                    $galaxyTags[$tag['name']] = true;
                }
            }
            $cards[$uuid] = [
                'uuid' => $uuid,
                'info' => $event['info'] ?? null,
                'date' => $event['date'] ?? null,
                'timestamp' => $event['timestamp'] ?? null,
                'threat_level_id' => $event['threat_level_id'] ?? null,
                'analysis' => $event['analysis'] ?? null,
                'Orgc' => ['name' => $orgc['name'] ?? null, 'uuid' => $orgc['uuid'] ?? null],
                'Tag' => $tags,
                'Galaxy' => [],
            ];
        }
        if (empty($galaxyTags)) {
            return $cards;
        }

        $clusters = ClassRegistry::init('GalaxyCluster')->fetchGalaxyClusters($user, [
            'conditions' => ['GalaxyCluster.tag_name' => array_keys($galaxyTags)],
            'fields' => ['GalaxyCluster.tag_name', 'GalaxyCluster.value', 'GalaxyCluster.type'],
        ]);
        $byTag = [];
        foreach ($clusters as $cluster) {
            $byTag[strtolower($cluster['GalaxyCluster']['tag_name'])] = [
                'type' => $cluster['GalaxyCluster']['type'],
                'value' => $cluster['GalaxyCluster']['value'],
            ];
        }
        foreach ($cards as &$card) {
            $tags = [];
            $galaxies = [];
            foreach ($card['Tag'] as $tag) {
                $cluster = $byTag[strtolower($tag['name'])] ?? null;
                if ($cluster === null) {
                    $tags[] = $tag;
                    continue;
                }
                $galaxies[$cluster['type']]['type'] = $cluster['type'];
                $galaxies[$cluster['type']]['GalaxyCluster'][] = ['value' => $cluster['value']];
            }
            $card['Tag'] = $tags;
            $card['Galaxy'] = array_values($galaxies);
        }
        return $cards;
    }

    /**
     * Load remote file with cache support and etag checking.
     * @param array $feed
     * @param HttpSocket $HttpSocket
     * @return string
     * @throws HttpSocketHttpException
     */
    private function getFreetextFeedRemote(array $feed, HttpSocket $HttpSocket)
    {
        $feedCache = self::CACHE_DIR . 'misp_feed_' . (int)$feed['Feed']['id'] . '.cache.gz';
        $feedCacheEtag = self::CACHE_DIR . 'misp_feed_' . (int)$feed['Feed']['id'] . '.etag';

        $etag = null;
        if (file_exists($feedCache)) {
            if (time() - filemtime($feedCache) < 600) {
                try {
                    return FileAccessTool::readCompressedFile($feedCache);
                } catch (Exception $e) {
                    // ignore
                }
            } else if (file_exists($feedCacheEtag)) {
                $etag = file_get_contents($feedCacheEtag);
            }
        }

        try {
            $response = $this->feedGetUriRemote($feed, $feed['Feed']['url'], $HttpSocket, $etag);
        } catch (HttpSocketHttpException $e) {
            if ($e->getCode() === 304) { // not modified
                try {
                    return FileAccessTool::readCompressedFile($feedCache);
                } catch (Exception $e) {
                    return $this->feedGetUriRemote($feed, $feed['Feed']['url'], $HttpSocket); // cache file is not readable, fetch without etag
                }
            } else {
                throw $e;
            }
        }

        try {
            FileAccessTool::writeCompressedFile($feedCache, $response->body);
            if ($response->getHeader('etag')) {
                FileAccessTool::writeToFile($feedCacheEtag, $response->getHeader('etag'));
            }
        } catch (Exception $e) {
            FileAccessTool::deleteFileIfExists($feedCacheEtag);
            $this->logException("Could not save file `$feedCache` to cache.", $e, LOG_NOTICE);
        }

        return $response->body;
    }

    /**
     * @param array $feed
     * @param HttpSocket|null $HttpSocket Null can be for local feed
     * @param string $type
     * @return array|bool
     * @throws Exception
     */
    public function getFreetextFeed($feed, ?HttpSocket $HttpSocket = null, $type = 'freetext')
    {
        if ($this->isFeedLocal($feed)) {
            $feedUrl = $feed['Feed']['url'];
            $data = $this->feedGetUri($feed, $feedUrl, $HttpSocket);
        } else {
            $data = $this->getFreetextFeedRemote($feed, $HttpSocket);
        }

        App::uses('ComplexTypeTool', 'Tools');
        $complexTypeTool = new ComplexTypeTool();
        $this->Warninglist = ClassRegistry::init('Warninglist');
        $complexTypeTool->setTLDs($this->Warninglist->fetchTLDLists());
        $complexTypeTool->setSecurityVendorDomains($this->Warninglist->fetchSecurityVendorDomains());
        $settings = array();
        if (!empty($feed['Feed']['settings']) && !is_array($feed['Feed']['settings'])) {
            $feed['Feed']['settings'] = json_decode($feed['Feed']['settings'], true);
        }
        if (isset($feed['Feed']['settings'][$type])) {
            $settings = $feed['Feed']['settings'][$type];
        }
        if (isset($feed['Feed']['settings']['common'])) {
            $settings = array_merge($settings, $feed['Feed']['settings']['common']);
        }
        $resultArray = $complexTypeTool->checkComplexRouter($data, $type, $settings);
        $this->Attribute = ClassRegistry::init('MispAttribute');
        $typeDefinitions = $this->Attribute->typeDefinitions;
        foreach ($resultArray as &$value) {
            $definition = $typeDefinitions[$value['default_type']];
            $value['category'] = $definition['default_category'];
            $value['to_ids'] = $definition['to_ids'];
        }
        return $resultArray;
    }

    /**
     * Conditions restricting a feed listing to the feeds $user may see.
     *
     * Single source for the rule FeedsController::__canViewFeed applies to
     * one feed: site admins and members of the host organisation see every
     * feed, everyone else sees only the ones flagged lookup_visible. An
     * empty array means "no restriction".
     *
     * @param array $user
     * @return array
     */
    public function visibleConditions(array $user)
    {
        if (!empty($user['Role']['perm_site_admin'])) {
            return array();
        }
        $hostOrgId = (int)Configure::read('MISP.host_org_id');
        // Both sides cast: org_id arrives from the database as a string, and
        // an unset host_org_id casts to 0, which matches no organisation.
        if (!empty($hostOrgId) && (int)$user['org_id'] === $hostOrgId) {
            return array();
        }
        return array('Feed.lookup_visible' => 1);
    }

    public function getFreetextFeedCorrelations($data, $feedId, array $user)
    {
        $values = array();
        foreach ($data as $key => $value) {
            $values[] = $value['value'];
        }
        $this->Attribute = ClassRegistry::init('MispAttribute');
        $redis = $this->setupRedis();
        if ($redis !== false) {
            // `url` is deliberately absent. The whole row is pushed into
            // $data[...]['feed_correlations'] below and returned to the
            // caller by the REST branch of FeedsController::__previewFreetext.
            // Nothing renders or reads the URL: it was disclosure with no
            // consumer.
            //
            // The listing is also scoped to what the caller may see. Without
            // visibleConditions() this query reached across every cached feed
            // on the instance - __canViewFeed gates which feed you may
            // preview, but placed no restriction on which feeds appear inside
            // that preview's payload, so a public feed disclosed the names of
            // feeds the instance had marked as not disclosable.
            $conditions = array('Feed.id !=' => $feedId);
            $conditions = array_merge($conditions, $this->visibleConditions($user));
            $feeds = $this->find('all', array(
                'recursive' => -1,
                'conditions' => $conditions,
                'fields' => array('id', 'name', 'provider', 'source_format')
            ));
            foreach ($feeds as $k => $v) {
                if (!$redis->exists('misp:feed_cache:' . $v['Feed']['id'])) {
                    unset($feeds[$k]);
                }
            }
        } else {
            return array();
        }
        // Scoped to what $user may actually read. These were two raw
        // find('list') calls filtered only on `deleted = 0`, with no user
        // and no ACL - and MispAttribute has no beforeFind hook to catch
        // that - so the preview reported correlations against events the
        // caller cannot open, and FeedsController then resolved those ids
        // to their Event.info. fetchAttributesSimple() applies
        // buildConditions($user), which covers event distribution, the
        // caller's own org, sharing groups, and attribute- and
        // object-level distribution; for a site admin it is empty, so
        // they lose nothing.
        //
        // One find with an OR replaces the pair: the previous version ran
        // value1 and value2 separately and array_merge_recursive'd the
        // results, which appended duplicates because event ids are numeric
        // keys. Grouping by the matched value here dedupes instead.
        $valueSet = array_flip($values);
        $correlatingAttributes = $this->Attribute->fetchAttributesSimple($user, array(
            'conditions' => array(
                'Attribute.deleted' => 0,
                'OR' => array(
                    'Attribute.value1' => $values,
                    'Attribute.value2' => $values,
                ),
            ),
            'fields' => array('Attribute.event_id', 'Attribute.value1_id', 'Attribute.value2_id'),
        ));
        $correlations = array();
        foreach ($correlatingAttributes as $correlatingAttribute) {
            $eventId = $correlatingAttribute['Attribute']['event_id'];
            foreach (array('value1', 'value2') as $valueField) {
                $value = $correlatingAttribute['Attribute'][$valueField];
                // Skip the empty value2 that every non-composite attribute
                // carries, so an empty feed line cannot match the lot.
                if ($value === '' || $value === null || !isset($valueSet[$value])) {
                    continue;
                }
                $correlations[$value][$eventId] = $eventId;
            }
        }
        foreach ($data as $key => $value) {
            if (isset($correlations[$value['value']])) {
                $data[$key]['correlations'] = array_values($correlations[$value['value']]);
            }
            if ($redis) {
                foreach ($feeds as $k => $v) {
                    if ($redis->sismember('misp:feed_cache:' . $v['Feed']['id'], md5($value['value']))) {
                        $data[$key]['feed_correlations'][] = array($v);
                    }
                }
            }
        }
        return $data;
    }

    /**
     * Attach correlations from cached servers or feeds.
     *
     * @param array $attributes
     * @param array $user
     * @param array $event
     * @param bool $overrideLimit Override hardcoded limit for 10 000 correlations.
     * @param string $scope `Feed` or `Server`
     * @return array
     */
    public function attachFeedCorrelations(array $attributes, array $user, array &$event, $overrideLimit = false, $scope = 'Feed')
    {
        if (!isset($user['Role']['perm_view_feed_correlations']) || $user['Role']['perm_view_feed_correlations'] != true) {
            return $attributes;
        }
        if (empty($attributes)) {
            return $attributes;
        }

        try {
            $redis = $this->setupRedisWithException();
        } catch (Exception $e) {
            return $attributes;
        }

        $cachePrefix = 'misp:' . strtolower($scope) . '_cache:';

        // Skip if redis cache for $scope is empty.
        if ($redis->sCard($cachePrefix . 'combined') === 0) {
            return $attributes;
        }

        if (!isset($this->Attribute)) {
            $this->Attribute = ClassRegistry::init('MispAttribute');
        }
        $compositeTypes = $this->Attribute->getCompositeTypes();

        $pipe = $redis->pipeline();
        $hashTable = [];
        $redisResultToAttributePosition = [];

        foreach ($attributes as $k => $attribute) {
            if (in_array($attribute['type'], MispAttribute::NON_CORRELATING_TYPES, true)) {
                continue; // attribute type is not correlateable
            }
            if (!empty($attribute['disable_correlation'])) {
                continue; // attribute correlation is disabled
            }

            if (in_array($attribute['type'], $compositeTypes, true)) {
                list($value1, $value2) = explode('|', $attribute['value']);
                $parts = [$value1];

                if (!in_array($attribute['type'], MispAttribute::PRIMARY_ONLY_CORRELATING_TYPES, true)) {
                    $parts[] = $value2;
                }
            } else {
                $parts = [$attribute['value']];

                // Some feeds contains URL without protocol, so if attribute is URL and value contains protocol,
                // we will check also value without protocol.
                if ($attribute['type'] === 'url' || $attribute['type'] === 'uri') {
                    $protocolPos = strpos($attribute['value'], '://');
                    if ($protocolPos !== false) {
                        $parts[] = substr($attribute['value'], $protocolPos + 3);
                    }
                }
            }

            foreach ($parts as $part) {
                $md5 = md5($part);
                $hashTable[] = $md5;
                $redis->sismember($cachePrefix . 'combined', $md5);
                $redisResultToAttributePosition[] = $k;
            }
        }

        if (empty($redisResultToAttributePosition)) {
            // No attribute that can be correlated
            $pipe->discard();
            return $attributes;
        }

        $results = $pipe->exec();

        $hitIds = [];
        foreach ($results as $k => $result) {
            if ($result) {
                $hitIds[] = $k;
            }
        }

        if (empty($hitIds)) {
            return $attributes; // nothing matches, skip
        }

        $hitCount = count($hitIds);
        if (!$overrideLimit && $hitCount > 10000) {
            $event['FeedCount'] = $hitCount;
            foreach ($hitIds as $k) {
                $attributes[$redisResultToAttributePosition[$k]]['FeedHit'] = true;
            }
            return $attributes;
        }

        $sources = $this->getCachedFeedsOrServers($user, $scope);
        if ($scope == 'Server' && !$user['Role']['perm_site_admin'] && $user['org_id'] != Configure::read('MISP.host_org_id')) {
            // Filter fields that shouldn't be visible to everyone
            $allowedFieldsForAllUsers = array_flip(['id', 'name',]);
            $sources = array_map(function($source) use($scope, $allowedFieldsForAllUsers) {
                return [$scope => array_intersect_key($source[$scope], $allowedFieldsForAllUsers)];
            }, $sources);
        }
        foreach ($sources as $source) {
            $sourceId = $source[$scope]['id'];

            $pipe = $redis->pipeline();
            foreach ($hitIds as $k) {
                $redis->sismember($cachePrefix . $sourceId, $hashTable[$k]);
            }
            $sourceHits = $pipe->exec();
            $sourceHasHit = false;
            foreach ($sourceHits as $k => $hit) {
                if ($hit) {
                    if (!isset($event[$scope][$sourceId])) {
                        $event[$scope][$sourceId] = $source[$scope];
                    }

                    $attributePosition = $redisResultToAttributePosition[$hitIds[$k]];
                    $alreadyAttached = isset($attributes[$attributePosition][$scope]) &&
                        in_array($sourceId, array_column($attributes[$attributePosition][$scope], 'id'));
                    if (!$alreadyAttached) {
                        $attributes[$attributePosition][$scope][] = $source[$scope];
                    }
                    $sourceHasHit = true;
                }
            }
            // Append also exact MISP feed or server event UUID
            // TODO: This can be optimised in future to do that in one pass
            if ($sourceHasHit && ($scope === 'Server' || $source[$scope]['source_format'] === 'misp')) {
                if (
                    $scope === 'Server' &&
                    !$user['Role']['perm_site_admin'] && $user['org_id'] != Configure::read('MISP.host_org_id')
                ) {
                    continue; // Non-privileged users cannot see the hits for server
                }
                $pipe = $redis->pipeline();
                $eventUuidHitPosition = [];
                foreach ($hitIds as $sourceHitPos => $k) {
                    if ($sourceHits[$sourceHitPos]) {
                        $redis->smembers($cachePrefix . 'event_uuid_lookup:' . $hashTable[$k]);
                        $eventUuidHitPosition[] = $redisResultToAttributePosition[$k];
                    }
                }
                $mispFeedHits = $pipe->exec();
                foreach ($mispFeedHits as $sourceHitPos => $feedUuidMatches) {
                    if (empty($feedUuidMatches)) {
                        continue;
                    }
                    foreach ($feedUuidMatches as $url) {
                        list($feedId, $eventUuid) = explode('/', $url);
                        if ($feedId != $sourceId) {
                            continue; // just process current source, skip others
                        }

                        if (empty($event[$scope][$feedId]['event_uuids']) || !in_array($eventUuid, $event[$scope][$feedId]['event_uuids'])) {
                            $event[$scope][$feedId]['event_uuids'][] = $eventUuid;
                        }
                        $attributePosition = $eventUuidHitPosition[$sourceHitPos];
                        foreach ($attributes[$attributePosition][$scope] as $tempKey => $tempFeed) {
                            if ($tempFeed['id'] == $feedId) {
                                if (empty($attributes[$attributePosition][$scope][$tempKey]['event_uuids']) || !in_array($eventUuid, $attributes[$attributePosition][$scope][$tempKey]['event_uuids'])) {
                                    $attributes[$attributePosition][$scope][$tempKey]['event_uuids'][] = $eventUuid;
                                }
                                break;
                            }
                        }
                    }
                }
            }
        }

        if (isset($event[$scope])) {
            $event[$scope] = array_values($event[$scope]);
        }

        return $attributes;
    }

    /**
     * Return just feeds or servers that has some data in Redis cache.
     * @param array $user
     * @param string $scope 'Feed' or 'Server'
     * @return array
     */
    private function getCachedFeedsOrServers(array $user, $scope)
    {
        if ($scope === 'Feed') {
            $params = array(
                'recursive' => -1,
                'fields' => array('id', 'name', 'url', 'provider', 'source_format', 'lookup_visible')
            );
            if (!$user['Role']['perm_site_admin']) {
                $params['conditions'] = array('Feed.lookup_visible' => 1);
            }
            $sources = $this->find('all', $params);
        } else {
            $params = array(
                'recursive' => -1,
                'fields' => array('id', 'name', 'url')
            );
            if (!$user['Role']['perm_site_admin']) {
                $params['conditions'] = array('Server.caching_enabled' => 1);
            }
            $this->Server = ClassRegistry::init('Server');
            $sources = $this->Server->find('all', $params);
        }

        try {
            $redis = $this->setupRedisWithException();
            $pipe = $redis->pipeline();
            $cachePrefix = 'misp:' . strtolower($scope) . '_cache:';
            foreach ($sources as $source) {
                $pipe->exists($cachePrefix . $source[$scope]['id']);
            }
            $results = $pipe->exec();
            foreach ($sources as $k => $source) {
                if (!$results[$k]) {
                    unset($sources[$k]);
                }
            }
        } catch (Exception $e) {
        }

        return $sources;
    }

    /**
     * @param array $actions
     * @param array $feed
     * @param HttpSocket|null $HttpSocket
     * @param array $user
     * @param int|false $jobId
     * @return array
     * @throws Exception
     */
    private function downloadFromFeed(array $actions, array $feed, ?HttpSocket $HttpSocket, array $user, $jobId = false)
    {
        $total = count($actions['add']) + count($actions['edit']);
        $currentItem = 0;
        $this->Event = ClassRegistry::init('Event');
        $results = array(
            'add' => array('successes' => 0, 'failures' => 0, 'errors' => array()),
            'edit' => array('successes' => 0, 'failures' => 0, 'errors' => array())
        );
        $filterRules = $this->__prepareFilterRules($feed);

        foreach ($actions['add'] as $uuid) {
            try {
                $result = $this->__addEventFromFeed($HttpSocket, $feed, $uuid, $user, $filterRules);
                if ($result === true) {
                    $results['add']['successes']++;
                } else if ($result !== 'blocked') {
                    $results['add']['failures']++;
                    if (count($results['add']['errors']) < 100) {
                        $results['add']['errors'][] = array('uuid' => $uuid, 'reason' => $result);
                    }
                    $this->log("Could not add event '$uuid' from feed {$feed['Feed']['id']}: $result", LOG_WARNING);
                }
            } catch (Exception $e) {
                $this->logException("Could not add event '$uuid' from feed {$feed['Feed']['id']}.", $e);
                $results['add']['failures']++;
                if (count($results['add']['errors']) < 100) {
                    $results['add']['errors'][] = array('uuid' => $uuid, 'reason' => $e->getMessage());
                }
            }

            $this->__cleanupFile($feed, '/' . $uuid . '.json');
            $this->jobProgress($jobId, null, 100 * (($currentItem + 1) / $total));
            $currentItem++;
        }

        foreach ($actions['edit'] as $uuid) {
            try {
                $result = $this->__updateEventFromFeed($HttpSocket, $feed, $uuid, $user, $filterRules);
                if ($result === true) {
                    $results['edit']['successes']++;
                } else if ($result !== 'blocked') {
                    $results['edit']['failures']++;
                    if (count($results['edit']['errors']) < 100) {
                        $results['edit']['errors'][] = array('uuid' => $uuid, 'reason' => $result);
                    }
                    $this->log("Could not edit event '$uuid' from feed {$feed['Feed']['id']}: " . json_encode($result), LOG_WARNING);
                }
            } catch (Exception $e) {
                $this->logException("Could not edit event '$uuid' from feed {$feed['Feed']['id']}.", $e);
                $results['edit']['failures']++;
                if (count($results['edit']['errors']) < 100) {
                    $results['edit']['errors'][] = array('uuid' => $uuid, 'reason' => $e->getMessage());
                }
            }

            $this->__cleanupFile($feed, '/' . $uuid . '.json');
            if ($currentItem % 10 === 0) {
                $this->jobProgress($jobId, null, 100 * (($currentItem + 1) / $total));
            }
            $currentItem++;
        }

        return $results;
    }

    private function __createFeedRequest($headers = false)
    {
        $version = $this->checkMISPVersion();
        $version = implode('.', $version);
        $commit = $this->checkMIPSCommit();
        $result = array(
            'header' => array(
                'Accept' => array('application/json', 'text/plain', 'text/*'),
                'MISP-version' => $version,
                'MISP-uuid' => Configure::read('MISP.uuid'),
                'User-Agent' => 'MISP ' . $version . (empty($commit) ? '' : ' - #' . $commit),
            )
        );

        if ($commit) {
            $result['header']['commit'] = $commit;
        }

        if (!empty($headers)) {
            $lines = explode("\n", $headers);
            foreach ($lines as $line) {
                if (!empty($line)) {
                    $kv = explode(':', $line);
                    if (!empty($kv[0]) && !empty($kv[1])) {
                        if (!in_array($kv[0], array('commit', 'MISP-version', 'MISP-uuid', 'User-Agent'))) {
                            $result['header'][trim($kv[0])] = trim($kv[1]);
                        }
                    }
                }
            }
        }
        return $result;
    }

    private function __checkIfEventBlockedByFilter($event, $filterRules)
    {
        $fields = array('tags' => 'Tag', 'orgs' => 'Orgc');
        $prefixes = array('OR', 'NOT');
        foreach ($fields as $field => $fieldModel) {
            foreach ($prefixes as $prefix) {
                if (!empty($filterRules[$field][$prefix])) {
                    $found = false;
                    if (isset($event['Event'][$fieldModel]) && !empty($event['Event'][$fieldModel])) {
                        if (!isset($event['Event'][$fieldModel][0])) {
                            $event['Event'][$fieldModel] = array(0 => $event['Event'][$fieldModel]);
                        }
                        foreach ($event['Event'][$fieldModel] as $object) {
                            foreach ($filterRules[$field][$prefix] as $temp) {
                                if (stripos($object['name'], $temp) !== false) {
                                    $found = true;
                                    break 2;
                                }
                            }
                        }
                    }
                    if ($prefix === 'OR' && !$found) {
                        return false;
                    }
                    if ($prefix !== 'OR' && $found) {
                        return false;
                    }
                }
            }
        }
        $url_params = !empty($filterRules['url_params']) ? $filterRules['url_params'] : [];
        if (!$this->passesURLParamFilters($url_params, $event['Event'])) {
            return false;
        }
        return true;
    }

    private function __filterEventsIndex(array $events, array $feed)
    {
        $filterRules = $this->__prepareFilterRules($feed);
        if (!$filterRules) {
            $filterRules = array();
        }
        foreach ($events as $k => $event) {
            if (isset($event['orgc']) && !isset($event['Orgc'])) { // fix key case
                $event['Orgc'] = $event['orgc'];
                unset($event['orgc']);
                $events[$k] = $event;
            }

            if (isset($filterRules['orgs']['OR']) && !empty($filterRules['orgs']['OR']) && !in_array($event['Orgc']['name'], $filterRules['orgs']['OR'])) {
                unset($events[$k]);
                continue;
            }
            if (isset($filterRules['orgs']['NOT']) && !empty($filterRules['orgs']['NOT']) && in_array($event['Orgc']['name'], $filterRules['orgs']['NOT'])) {
                unset($events[$k]);
                continue;
            }
            if (isset($filterRules['tags']['OR']) && !empty($filterRules['tags']['OR'])) {
                if (!isset($event['Tag']) || empty($event['Tag'])) {
                    unset($events[$k]);
                }
                $found = false;
                foreach ($event['Tag'] as $tag) {
                    foreach ($filterRules['tags']['OR'] as $filterTag) {
                        if (strpos(strtolower($tag['name']), strtolower($filterTag))) {
                            $found = true;
                        }
                    }
                }
                if (!$found) {
                    unset($events[$k]);
                    continue;
                }
            }
            if (isset($filterRules['tags']['NOT']) && !empty($filterRules['tags']['NOT'])) {
                if (isset($event['Tag']) && !empty($event['Tag'])) {
                    $found = false;
                    foreach ($event['Tag'] as $tag) {
                        foreach ($filterRules['tags']['NOT'] as $filterTag) {
                            if (strpos(strtolower($tag['name']), strtolower($filterTag))) {
                                $found = true;
                            }
                        }
                    }
                    if ($found) {
                        unset($events[$k]);
                    }
                }
            }
            $url_params = !empty($filterRules['url_params']) ? $filterRules['url_params'] : [];
            if (!$this->passesURLParamFilters($url_params, $event)) {
                unset($events[$k]);
            }
        }
        return $events;
    }

    private function passesURLParamFilters($url_params, $event): bool
    {
        $this->Attribute = ClassRegistry::init('MispAttribute');
        if (!empty($url_params['timestamp'])) {
            $timestamps = $this->Attribute->setTimestampConditions($url_params['timestamp'], [], '', true);
            if (is_array($timestamps)) {
                if ($event['timestamp'] < $timestamps[0] || $event['timestamp'] > $timestamps[1]) {
                    return false;
                }
            } else {
                if ($event['timestamp'] < $timestamps) {
                    return false;
                }
            }
        }
        if (!empty($url_params['publish_timestamp'])) {
            $timestamps = $this->Attribute->setTimestampConditions($url_params['publish_timestamp'], [], '', true);
            if (is_array($timestamps)) {
                if ($event['timestamp'] < $timestamps[0] || $event['timestamp'] > $timestamps[1]) {
                    return false;
                }
            } else {
                if ($event['timestamp'] < $timestamps) {
                    return false;
                }
            }
        }
        return true;
    }

    /**
     * @param array $feed
     * @param string $uuid
     * @param array $user
     * @return array|bool
     * @throws Exception
     */
    public function downloadAndSaveEventFromFeed(array $feed, $uuid, array $user)
    {
        $errorMessage = null;
        $fingerprint = false;
        $event = $this->downloadEventFromFeed($feed, $uuid, false, $errorMessage, $fingerprint);
        if (!is_array($event) || isset($event['code'])) {
            return false;
        }
        return SharingGroup::captureRemote(null, function () use ($event, $user, $fingerprint, $feed) {
            return $this->__saveEvent($event, $user, $fingerprint, $feed);
        });
    }

    /**
     * How many attributes and objects these events of a MISP feed hold, as its
     * event preview counts them, for the preview index: a manifest carries no
     * counts.
     *
     * @param array $feed
     * @param array $events uuid => manifest timestamp
     * @param bool $download false answers from the cache alone
     * @return array as RemoteEventCounts::read()
     */
    public function previewCounts(array $feed, array $events, $download = true)
    {
        App::uses('RemoteEventCounts', 'Tools');
        return RemoteEventCounts::read(
            'misp:feed_preview_counts:' . (int)$feed['Feed']['id'],
            $events,
            $download ? function ($uuid) use ($feed) {
                return $this->downloadEventFromFeed($feed, $uuid, true);
            } : null
        );
    }

    /**
     * @param array $feed
     * @param string $uuid
     * @return bool|string|array
     * @throws Exception
     */
    public function downloadEventFromFeed(array $feed, $uuid, $permissive = false, &$error_message = null, &$fingerprint = false)
    {
        $filerRules = $this->__prepareFilterRules($feed);
        $HttpSocket = ($this->isFeedLocal($feed) || $this->isGatheringFeed($feed)) ? null : $this->__setupHttpSocket();
        $event = $this->downloadAndParseEventFromFeed($feed, $uuid, $HttpSocket, $permissive, $error_message, $fingerprint);
        if ($permissive) {
            $event['Event']['error_message'] = $error_message;
        }
        return $this->__prepareEvent($event, $feed, $filerRules);
    }

    /**
     * @param array $event
     * @param array $user
     * @param string|false $fingerprint Of the key that verified a protected event's signature
     * @param array|null $feed
     * @return array
     */
    private function __saveEvent(array $event, array $user, $fingerprint = false, $feed = null)
    {
        $this->Event = ClassRegistry::init('Event');
        $existingEvent = $this->Event->find('first', array(
            'conditions' => array('Event.uuid' => $event['Event']['uuid']),
            'recursive' => -1,
            'fields' => array('Event.uuid', 'Event.id', 'Event.timestamp')
        ));
        $result = array();
        if (!empty($existingEvent)) {
            $result['action'] = 'edit';
            if ($existingEvent['Event']['timestamp'] < $event['Event']['timestamp']) {
                $result['result'] = $this->Event->_edit($event, $user);
            } else {
                $result['result'] = 'No change';
            }
        } else {
            $result['action'] = 'add';
            $createdId = 0;
            $validationErrors = [];
            $result['result'] = $this->Event->_add($event, true, $user, 0, null, false, null, $createdId, $validationErrors, $fingerprint, $feed);
        }
        return $result;
    }

    /**
     * @param array $event
     * @param array $feed
     * @param array $filterRules
     * @return array|string
     */
    private function __prepareEvent($event, array $feed, $filterRules)
    {
        if (isset($event['response'])) {
            $event = $event['response'];
        }
        if (isset($event[0])) {
            $event = $event[0];
        }
        if (!isset($event['Event']['uuid'])) {
            throw new InvalidArgumentException("Event UUID field missing.");
        }
        if (isset($event['Event']['orgc']) && !isset($event['Event']['Orgc'])) { // fix key case
            $event['Event']['Orgc'] = $event['Event']['orgc'];
            unset($event['Event']['orgc']);
        }
        if (5 == $feed['Feed']['distribution'] && isset($event['Event']['distribution'])) {
            // We inherit the distribution from the feed and should not rewrite the distributions.
            // MISP magically parses the Sharing Group info and creates the SG if it didn't exist.
        } else {
            // rewrite the distributions to the one configured by the Feed settings
            // overwrite Event distribution
            if (5 == $feed['Feed']['distribution']) {
                // We said to inherit the distribution from the feed, but the feed does not contain distribution
                // rewrite the event to My org only distribution, and set all attributes to inherit the event distribution
                $event['Event']['distribution'] = 0;
                $event['Event']['sharing_group_id'] = 0;
            } else {
                $event['Event']['distribution'] = $feed['Feed']['distribution'];
                $event['Event']['sharing_group_id'] = $feed['Feed']['sharing_group_id'];
                $event['Event']['locked'] = !empty($feed['Feed']['lock_events']) ? 1 : 0;
                if ($feed['Feed']['sharing_group_id']) {
                    $sg = $this->SharingGroup->find('first', array(
                        'recursive' => -1,
                        'conditions' => array('SharingGroup.id' => $feed['Feed']['sharing_group_id'])
                    ));
                    if (!empty($sg)) {
                        $event['Event']['SharingGroup'] = $sg['SharingGroup'];
                    } else {
                        // We have an SG ID for the feed, but the SG is gone. Make the event private as a fall-back.
                        $event['Event']['distribution'] = 0;
                        $event['Event']['sharing_group_id'] = 0;
                    }
                }
            }
            // overwrite Attributes and Objects distribution to Inherit
            if (!empty($event['Event']['Attribute'])) {
                foreach ($event['Event']['Attribute'] as $key => $attribute) {
                    $event['Event']['Attribute'][$key]['distribution'] = 5;
                }
            }
            if (!empty($event['Event']['Object'])) {
                foreach ($event['Event']['Object'] as $key => $object) {
                    $event['Event']['Object'][$key]['distribution'] = 5;
                    if (!empty($event['Event']['Object'][$key]['Attribute'])) {
                        foreach ($event['Event']['Object'][$key]['Attribute'] as $a_key => $attribute) {
                            $event['Event']['Object'][$key]['Attribute'][$a_key]['distribution'] = 5;
                        }
                    }
                }
            }
        }
        if ($feed['Feed']['tag_id'] || $feed['Feed']['tag_collection_id']) {
            if (empty($feed['Tag']['name'])) {
                $feed_tag = $this->Tag->find('first', [
                    'conditions' => [
                        'Tag.id' => $feed['Feed']['tag_id']
                    ],
                    'recursive' => -1,
                    'fields' => ['Tag.name', 'Tag.colour', 'Tag.id']
                ]);
                if (!empty($feed_tag)) {
                    $feed['Tag'] = $feed_tag['Tag'];
                }
            }
            if (!isset($event['Event']['Tag'])) {
                $event['Event']['Tag'] = array();
            }

            if (!empty($feed['Feed']['tag_collection_id'])) {
                $this->TagCollection = ClassRegistry::init('TagCollection');
                $tagCollectionID = $feed['Feed']['tag_collection_id'];
                $tagCollection = $this->TagCollection->find('first', [
                    'recursive' => -1,
                    'conditions' => [
                        'TagCollection.id' => $tagCollectionID,
                    ],
                    'contain' => [
                        'TagCollectionTag' => ['Tag'],
                    ]
                ]);
                foreach ($tagCollection['TagCollectionTag'] as $collectionTag) {
                    $event['Event']['Tag'][] = $collectionTag['Tag'];
                }
            } else {
                $feedTag = $this->Tag->find('first', array('conditions' => array('Tag.id' => $feed['Feed']['tag_id']), 'recursive' => -1, 'fields' => array('Tag.name', 'Tag.colour', 'Tag.exportable')));
                if (!empty($feedTag)) {
                    $found = false;
                    foreach ($event['Event']['Tag'] as $tag) {
                        if (strtolower($tag['name']) === strtolower($feedTag['Tag']['name'])) {
                            $found = true;
                            break;
                        }
                    }
                    if (!$found) {
                        $event['Event']['Tag'][] = $feedTag['Tag'];
                    }
                }
            }
        }
        if (!$this->__checkIfEventBlockedByFilter($event, $filterRules)) {
            return 'blocked';
        }
        if (!empty($feed['Feed']['settings'])) {
            if (!empty($feed['Feed']['settings']['disable_correlation'])) {
                $event['Event']['disable_correlation'] = (bool) $feed['Feed']['settings']['disable_correlation'];
            }
            if (!empty($feed['Feed']['settings']['unpublish_event'])) {
                $event['Event']['published'] = false;
            }
        }
        return $event;
    }

    /**
     * @param array $feed
     * @return bool|mixed
     * @throws Exception
     */
    private function __prepareFilterRules($feed)
    {
        $filterRules = false;
        if (!empty($feed['Feed']['rules'])) {
            $filterRules = JsonTool::decode($feed['Feed']['rules']);
            $filterRules['url_params'] = !empty($filterRules['url_params']) ? JsonTool::decodeArray($filterRules['url_params']) : [];
        }
        return $filterRules;
    }

    private function __setupHttpSocket()
    {
        App::uses('SyncTool', 'Tools');
        $syncTool = new SyncTool();
        return $syncTool->setupHttpSocketFeed();
    }

    /**
     * @param HttpSocket|null $HttpSocket
     * @param array $feed
     * @param string $uuid
     * @param array $user
     * @param array|bool $filterRules
     * @return array|bool|string
     * @throws Exception
     */
    private function __addEventFromFeed(?HttpSocket $HttpSocket, $feed, $uuid, $user, $filterRules)
    {
        $errorMessage = null;
        $fingerprint = false;
        $event = $this->downloadAndParseEventFromFeed($feed, $uuid, $HttpSocket, false, $errorMessage, $fingerprint);
        $event = $this->__prepareEvent($event, $feed, $filterRules);
        if (is_array($event)) {
            $createdId = 0;
            $validationErrors = [];
            return $this->Event->_add($event, true, $user, 0, null, false, null, $createdId, $validationErrors, $fingerprint, $feed);
        } else {
            return $event;
        }
    }

    /**
     * @param HttpSocket|null $HttpSocket Null can be for local feed
     * @param array $feed
     * @param string $uuid
     * @param $user
     * @param array|bool $filterRules
     * @return mixed
     * @throws Exception
     */
    private function __updateEventFromFeed(?HttpSocket $HttpSocket, $feed, $uuid, $user, $filterRules)
    {
         $event = $this->downloadAndParseEventFromFeed($feed, $uuid, $HttpSocket);
        $event = $this->__prepareEvent($event, $feed, $filterRules);
        if (is_array($event)) {
            return $this->Event->_edit($event, $user, $uuid, $jobId = null);
        } else {
            return $event;
        }
    }

    public function addDefaultFeeds($newFeeds)
    {
        foreach ($newFeeds as $newFeed) {
            $existingFeed = $this->find('list', array('conditions' => array('Feed.url' => $newFeed['url'])));
            $success = true;
            if (empty($existingFeed)) {
                $this->create();
                $feed = array(
                    'name' => $newFeed['name'],
                    'provider' => $newFeed['provider'],
                    'url' => $newFeed['url'],
                    'enabled' => $newFeed['enabled'],
                    'caching_enabled' => !empty($newFeed['caching_enabled']) ? $newFeed['caching_enabled'] : 0,
                    'distribution' => 3,
                    'sharing_group_id' => 0,
                    'tag_id' => 0,
                    'default' => true,
                );
                $result = $this->save($feed) && $success;
            }
        }
        return $success;
    }

    /**
     * @param int $feedId
     * @param array $user
     * @param int|false $jobId
     * @return array|bool
     * @throws Exception
     */
    public function downloadFromFeedInitiator($feedId, $user, $jobId = false)
    {
        // A queue worker can reuse this model for multiple runs.
        $this->gatheringWorkspaces = [];
        $this->gatheringUser = $user;
        $this->gatheringImportCounts = null;
        $feed = $this->find('first', array(
            'conditions' => ['Feed.id' => $feedId],
            'recursive' => -1,
        ));
        if (empty($feed)) {
            throw new Exception("Feed with ID $feedId not found.");
        }

        if (!empty($feed['Feed']['settings'])) {
            $feed['Feed']['settings'] = json_decode($feed['Feed']['settings'], true);
        }

        if ($this->isGatheringFeed($feed)) {
            $this->gatheringImportCounts = $this->ingestGatheringFeed($feed, $user, $jobId);
            return $this->gatheringImportCounts['failed'] === 0;
        }

        $HttpSocket = ($this->isFeedLocal($feed) || $this->isGatheringFeed($feed)) ? null : $this->__setupHttpSocket();
        if ($feed['Feed']['source_format'] === 'misp') {
            $this->jobProgress($jobId, 'Fetching event manifest.');
            try {
                $actions = $this->getNewEventUuids($feed, $HttpSocket);
            } catch (Exception $e) {
                $this->logException("Could not get new event uuids for feed $feedId.", $e);
                $this->jobProgress($jobId, 'Could not fetch event manifest. See error log for more details.');
                return false;
            }

            if (empty($actions['add']) && empty($actions['edit'])) {
                return true;
            }

            $total = count($actions['add']) + count($actions['edit']);
            $this->jobProgress($jobId, __("Fetching %s events.", $total));
            $result = SharingGroup::captureRemote(null, function () use ($actions, $feed, $HttpSocket, $user, $jobId) {
                return $this->downloadFromFeed($actions, $feed, $HttpSocket, $user, $jobId);
            });
            $this->__cleanupFile($feed, '/manifest.json');
        } else {
            $this->jobProgress($jobId, 'Fetching data.');
            try {
                $temp = $this->getFreetextFeed($feed, $HttpSocket, $feed['Feed']['source_format']);
            } catch (Exception $e) {
                $this->logException("Could not get freetext feed $feedId", $e);
                $this->jobProgress($jobId, 'Could not fetch freetext feed. See error log for more details.');
                return false;
            }

            if (empty($temp)) {
                return true;
            }

            $data = array();
            foreach ($temp as $value) {
                $data[] = array(
                    'category' => $value['category'],
                    'type' => $value['default_type'],
                    'value' => $value['value'],
                    'to_ids' => $value['to_ids']
                );
            }
            unset($temp);

            $this->jobProgress($jobId, 'Saving data.', 50);

            try {
                $result = $this->saveFreetextFeedData($feed, $data, $user, $jobId);
            } catch (Exception $e) {
                $this->logException("Could not save freetext feed data for feed $feedId.", $e);
                return false;
            }

            $this->__cleanupFile($feed, '');
        }
        return $result;
    }

    /** @return array|null Aggregate counts from the latest gathering import, separate from its boolean status. */
    public function getGatheringImportCounts()
    {
        return $this->gatheringImportCounts;
    }

    private function __cleanupFile($feed, $file)
    {
        if ($this->isFeedLocal($feed)) {
            if (isset($feed['Feed']['delete_local_file']) && $feed['Feed']['delete_local_file']) {
                FileAccessTool::deleteFileIfExists($feed['Feed']['url'] . $file);
            }
        }
        return true;
    }

    /**
     * @param array $feed
     * @param array $data
     * @param array $user
     * @param int|bool $jobId
     * @return bool
     * @throws Exception
     */
    public function saveFreetextFeedData(array $feed, array $data, array $user, $jobId = false)
    {
        $this->Event = ClassRegistry::init('Event');

        if ($feed['Feed']['fixed_event'] && $feed['Feed']['event_id']) {
            $event = $this->Event->find('first', array('conditions' => array('Event.id' => $feed['Feed']['event_id']), 'recursive' => -1));
            if (empty($event)) {
                throw new Exception("The target event is no longer valid. Make sure that the target event {$feed['Feed']['event_id']} exists.");
            }
        } else {
            $this->Event->create();
            $orgc_id = $user['org_id'];
            if (!empty($feed['Feed']['orgc_id'])) {
                $orgc_id = $feed['Feed']['orgc_id'];
            }
            $disableCorrelation = false;
            if (!empty($feed['Feed']['settings'])) {
                $disableCorrelation = (bool)($feed['Feed']['settings']['disable_correlation'] ?? false);
            }
            $event = array(
                'info' => $feed['Feed']['name'] . ' feed',
                'analysis' => 2,
                'threat_level_id' => 4,
                'orgc_id' => $orgc_id,
                'org_id' => $user['org_id'],
                'date' => date('Y-m-d'),
                'distribution' => $feed['Feed']['distribution'],
                'sharing_group_id' => $feed['Feed']['sharing_group_id'],
                'user_id' => $user['id'],
                'disable_correlation' => $disableCorrelation,
            );
            $result = $this->Event->save($event);
            if (!$result) {
                throw new Exception('Something went wrong while creating a new event.');
            }
            $event = $this->Event->find('first', array('conditions' => array('Event.id' => $this->Event->id), 'recursive' => -1));
            if (empty($event)) {
                throw new Exception("The newly created event is no longer valid. Make sure that the target event {$this->Event->id} exists.");
            }
            if ($feed['Feed']['fixed_event']) {
                $feed['Feed']['event_id'] = $event['Event']['id'];
                if (!empty($feed['Feed']['settings'])) {
                    $feed['Feed']['settings'] = json_encode($feed['Feed']['settings']);
                }
                $this->save($feed);
            }
        }
        if ($feed['Feed']['fixed_event']) {
            $existsAttributesValueToId = $this->Event->Attribute->find('list', array(
                'conditions' => array(
                    'Attribute.deleted' => 0,
                    'Attribute.event_id' => $event['Event']['id']
                ),
                'recursive' => -1,
                'fields' => array('value', 'id')
            ));

            // Create event diff. After this cycle, `$data` will contains just attributes that do not exists in current
            // event and in `$existsAttributesValueToId` will contains just attributes that do not exists in current feed.
            foreach ($data as $k => $dataPoint) {
                if (isset($existsAttributesValueToId[$dataPoint['value']])) {
                    unset($data[$k]);
                    unset($existsAttributesValueToId[$dataPoint['value']]);
                    continue;
                }

                // Because some types can be saved in modified version (for example, IPv6 address is convert to compressed
                // format, we should also check if current event contains modified value.
                $modifiedValue = AttributeValidationTool::modifyBeforeValidation($dataPoint['type'], $dataPoint['value']);
                if (isset($existsAttributesValueToId[$modifiedValue])) {
                    unset($data[$k]);
                    unset($existsAttributesValueToId[$modifiedValue]);
                }
            }
            if ($feed['Feed']['delta_merge'] && !empty($existsAttributesValueToId)) {
                $attributesToDelete = $this->Event->Attribute->find('all', array(
                    'conditions' => array(
                        'Attribute.id' => array_values($existsAttributesValueToId)
                    ),
                    'recursive' => -1
                ));
                foreach ($attributesToDelete as $k => $attribute) {
                    $attributesToDelete[$k]['Attribute']['deleted'] = 1;
                    unset($attributesToDelete[$k]['Attribute']['timestamp']);
                }
                $saved = $this->Event->Attribute->saveMany($attributesToDelete); // We need to trigger callback methods
                if (!empty($attributesToDelete) && $saved) {
                    $this->Event->unpublishEvent($feed['Feed']['event_id']);
                }
            }
        }
        if (empty($data) && empty($attributesToDelete)) {
            return true;
        }

        $uniqueValues = array();
        foreach ($data as $key => $value) {
            if (isset($uniqueValues[$value['value']])) {
                unset($data[$key]);
                continue;
            }
            $data[$key]['event_id'] = $event['Event']['id'];
            $data[$key]['distribution'] = 5;
            $data[$key]['sharing_group_id'] = 0;
            $data[$key]['to_ids'] = $feed['Feed']['override_ids'] ? 0 : $value['to_ids'];
            $uniqueValues[$value['value']] = true;
        }
        foreach ($this->Event->Attribute->primedChunks($data, 100) as $k => $chunk) {
            $this->Event->Attribute->saveMany($chunk, ['validate' => true, 'parentEvent' => $event]);
            $this->jobProgress($jobId, null, 50 + round(($k * 100 + 1) / count($data) * 50));
        }
        if (!empty($data) || !empty($attributesToDelete)) {
            unset($event['Event']['timestamp']);
            unset($event['Event']['attribute_count']);
            $this->Event->save($event);
        }
        if ($feed['Feed']['publish']) {
            $this->Event->publishRouter($event['Event']['id'], null, $user);
        }
        if ($feed['Feed']['tag_id'] || $feed['Feed']['tag_collection_id']) {
            if (!empty($feed['Feed']['tag_collection_id'])) {
                $this->TagCollection = ClassRegistry::init('TagCollection');
                $tagCollectionID = $feed['Feed']['tag_collection_id'];
                $tagCollection = $this->TagCollection->find('first', [
                    'recursive' => -1,
                    'conditions' => [
                        'TagCollection.id' => $tagCollectionID,
                    ],
                    'contain' => [
                        'TagCollectionTag',
                    ]
                ]);
                foreach ($tagCollection['TagCollectionTag'] as $collectionTag) {
                    $this->Event->EventTag->attachTagToEvent($event['Event']['id'], ['id' => $collectionTag['tag_id']]);
                }
            } else {
                $this->Event->EventTag->attachTagToEvent($event['Event']['id'], ['id' => $feed['Feed']['tag_id']]);
            }
        }
        return true;
    }

    /**
     * @param $user - Not used
     * @param int|bool $jobId
     * @param string $scope
     * @return array
     * @throws Exception
     */
    public function cacheFeedInitiator($user, $jobId = false, $scope = 'freetext')
    {
        $params = array(
            'conditions' => array('caching_enabled' => 1),
            'recursive' => -1,
            'fields' => array('source_format', 'input_source', 'url', 'id', 'settings', 'headers')
        );
        $redis = $this->setupRedisWithException();
        if ($scope !== 'all') {
            if (is_numeric($scope)) {
                $params['conditions']['id'] = $scope;
            } elseif ($scope == 'freetext' || $scope == 'csv') {
                $params['conditions']['source_format'] = array('csv', 'freetext');
            } elseif ($scope == 'misp') {
                $redis->del($redis->keys('misp:feed_cache:event_uuid_lookup:*'));
                $params['conditions']['source_format'] = 'misp';
            } else {
                throw new InvalidArgumentException("Invalid value for scope, it must be integer or 'freetext', 'csv', 'misp' or 'all' string.");
            }
        } else {
            $redis->del('misp:feed_cache:combined');
            $redis->del($redis->keys('misp:feed_cache:event_uuid_lookup:*'));
        }
        $feeds = $this->find('all', $params);

        $results = array('successes' => 0, 'fails' => 0);
        foreach ($feeds as $k => $feed) {
            try {
                $cached = $this->__cacheFeed($feed, $redis, $jobId);
            } catch (RedisException $e) {
                $this->logException("Could not store the cache of feed {$feed['Feed']['id']}.", $e);
                $cached = false;
                $redis = $this->setupRedisWithException();
            }
            if ($cached) {
                $message = 'Feed ' . $feed['Feed']['id'] . ' cached.';
                $results['successes']++;
            } else {
                $message = 'Failed to cache feed ' . $feed['Feed']['id'] . '. See logs for more details.';
                $results['fails']++;
            }

            $this->jobProgress($jobId, $message, 100 * $k / count($feeds));
        }
        return $results;
    }

    /**
     * @param array $feeds
     * @return array
     */
    public function attachFeedCacheTimestamps(array $feeds)
    {
        try {
            $redis = $this->setupRedisWithException();
        } catch (Exception $e) {
            return $feeds;
        }

        $pipe = $redis->pipeline();
        foreach ($feeds as $feed) {
            $pipe->get('misp:feed_cache_timestamp:' . $feed['Feed']['id']);
        }
        $result = $redis->exec();
        foreach ($feeds as $k => $feed) {
            $feeds[$k]['Feed']['cache_timestamp'] = $result[$k];
        }
        return $feeds;
    }

    /**
     * @param array $feed
     * @param Redis $redis
     * @param int|false $jobId
     * @return bool
     */
    private function __cacheFeed($feed, $redis, $jobId = false)
    {
        $HttpSocket = ($this->isFeedLocal($feed) || $this->isGatheringFeed($feed)) ? null : $this->__setupHttpSocket();
        if ($feed['Feed']['source_format'] === 'misp') {
            $result = true;
            if (!$this->__cacheMISPFeedCache($feed, $redis, $HttpSocket, $jobId)) {
                $result = $this->__cacheMISPFeedTraditional($feed, $redis, $HttpSocket, $jobId);
            }
        } else {
            $result = $this->__cacheFreetextFeed($feed, $redis, $HttpSocket, $jobId);
        }

        if ($result) {
            $redis->set('misp:feed_cache_timestamp:' . $feed['Feed']['id'], time());
        }
        return $result;
    }

    /**
     * @param array $feed
     * @param Redis $redis
     * @param HttpSocket|null $HttpSocket
     * @param int|false $jobId
     * @return bool
     */
    private function __cacheFreetextFeed(array $feed, $redis, ?HttpSocket $HttpSocket = null, $jobId = false)
    {
        $feedId = $feed['Feed']['id'];

        $this->jobProgress($jobId, __("Feed %s: Fetching.", $feedId));

        try {
            $values = $this->getFreetextFeed($feed, $HttpSocket, $feed['Feed']['source_format']);
        } catch (Exception $e) {
            $this->logException("Could not get freetext feed $feedId", $e);
            $this->jobProgress($jobId, __('Could not fetch freetext feed %s. See error log for more details.', $feedId));
            return false;
        }

        // Convert values to MD5 hashes
        $md5Values = array_map('md5', array_column($values, 'value'));

        $redis->del('misp:feed_cache:' . $feedId);
        foreach (array_chunk($md5Values, 5000) as $k => $chunk) {
            $pipe = $redis->pipeline();
            if (method_exists($redis, 'sAddArray')) {
                $redis->sAddArray('misp:feed_cache:' . $feedId, $chunk);
                $redis->sAddArray('misp:feed_cache:combined', $chunk);
            } else {
                foreach ($chunk as $value) {
                    $redis->sAdd('misp:feed_cache:' . $feedId, $value);
                    $redis->sAdd('misp:feed_cache:combined', $value);
                }
            }
            $pipe->exec();
            $this->jobProgress($jobId, __('Feed %s: %s/%s values cached.', $feedId, $k * 5000, count($md5Values)));
        }
        return true;
    }

    /**
     * @param array $feed
     * @param Redis $redis
     * @param HttpSocket|null $HttpSocket
     * @param false $jobId
     * @return bool
     */
    private function __cacheMISPFeedTraditional($feed, $redis, ?HttpSocket $HttpSocket = null, $jobId = false)
    {
        $feedId = $feed['Feed']['id'];
        try {
            $manifest = $this->getManifest($feed, $HttpSocket);
        } catch (Exception $e) {
            $this->logException("Could not get manifest for feed $feedId.", $e);
            return false;
        }

        $redis->del('misp:feed_cache:' . $feedId);

        $k = 0;
        $this->Attribute = ClassRegistry::init('MispAttribute');
        foreach ($manifest as $uuid => $event) {
            try {
                $event = $this->downloadAndParseEventFromFeed($feed, $uuid, $HttpSocket);
            } catch (Exception $e) {
                $this->logException("Could not get and parse event '$uuid' for feed $feedId, ignoring event.", $e);
                # In case of missing event file, we ignore and pass to the next event.
                continue;
            }

            if (!empty($event['Event']['Attribute'])) {
                $commands = function () use ($event, $feedId) {
                    foreach ($event['Event']['Attribute'] as $attribute) {
                        if (!in_array($attribute['type'], MispAttribute::NON_CORRELATING_TYPES, true)) {
                            if (in_array($attribute['type'], $this->Attribute->getCompositeTypes(), true)) {
                                $value = explode('|', $attribute['value']);
                                if (in_array($attribute['type'], MispAttribute::PRIMARY_ONLY_CORRELATING_TYPES, true)) {
                                    unset($value[1]);
                                }
                            } else {
                                $value = [$attribute['value']];
                            }

                            foreach ($value as $v) {
                                $md5 = md5($v);
                                yield ['sAdd', 'misp:feed_cache:' . $feedId, $md5];
                                yield ['sAdd', 'misp:feed_cache:combined', $md5];
                                yield ['sAdd', 'misp:feed_cache:event_uuid_lookup:' . $md5, $feedId . '/' . $event['Event']['uuid']];
                            }
                        }
                    }
                };
                RedisTool::pipelineInBatches($redis, $commands());
            }

            $k++;
            if ($k % 10 == 0) {
                $this->jobProgress($jobId, "Feed $feedId: $k/" . count($manifest) . " events cached.");
            }
        }
        return true;
    }

    /**
     * @param array $feed
     * @param Redis $redis
     * @param HttpSocket|null $HttpSocket
     * @param false $jobId
     * @return bool
     */
    private function __cacheMISPFeedCache($feed, $redis, ?HttpSocket $HttpSocket = null, $jobId = false)
    {
        $feedId = $feed['Feed']['id'];

        try {
            $cache = $this->getCache($feed, $HttpSocket);
        } catch (Exception $e) {
            $this->logException("Could not get cache file for $feedId.", $e, LOG_NOTICE);
            return false;
        }

        $commands = function () use ($cache, $feedId) {
            yield ['del', 'misp:feed_cache:' . $feedId];
            foreach ($cache as $v) {
                list($hash, $eventUuid) = $v;
                yield ['sAdd', 'misp:feed_cache:' . $feedId, $hash];
                yield ['sAdd', 'misp:feed_cache:combined', $hash];
                yield ['sAdd', 'misp:feed_cache:event_uuid_lookup:' . $hash, "$feedId/$eventUuid"];
            }
        };
        RedisTool::pipelineInBatches($redis, $commands());
        $this->jobProgress($jobId, "Feed $feedId: cached via quick cache.");
        return true;
    }

    /**
     * The HTML comparison matrix uses the target type to distinguish feed
     * and server IDs.
     * REST callers retain the original ComparedFeed fields.
     */
    public function compareFeeds($limited = false, $includeSourceType = false)
    {
        $redis = $this->setupRedis();
        if ($redis === false) {
            return [];
        }

        [$cached, $keys] = $this->cachedComparisonSources($redis, $limited);
        $fields = [
            'id', 'input_source', 'source_format', 'url', 'provider', 'name',
            'default', 'values',
        ];
        if ($includeSourceType) {
            $fields[] = 'is_misp_server';
        }
        $fields = array_flip($fields);
        $summaries = [];
        foreach ($cached as $entry) {
            $summaries[] = array_intersect_key($entry['Feed'], $fields);
        }
        foreach ($this->feedIntersections($redis, $cached, $keys) as [$left, $right, $shared]) {
            if ($shared === null) {
                continue;
            }
            $cached[$left]['Feed']['ComparedFeed'][] = $summaries[$right] + [
                'overlap_count' => $shared,
                'overlap_percentage' => round(100 * $shared / $summaries[$left]['values']),
            ];
            $cached[$right]['Feed']['ComparedFeed'][] = $summaries[$left] + [
                'overlap_count' => $shared,
                'overlap_percentage' => round(100 * $shared / $summaries[$right]['values']),
            ];
        }
        return $cached;
    }

    /**
     * @return array|null null when the feed cache cannot be reached
     */
    public function feedOverlapSummary($limited = false): ?array
    {
        $redis = $this->setupRedis();
        if ($redis === false) {
            return null;
        }
        [$cached, $keys] = $this->cachedComparisonSources($redis, $limited);
        foreach (FeedOverlap::uniqueCounts($redis, $keys) as $index => $unique) {
            $cached[$index]['Feed']['unique'] = $unique;
        }
        return FeedOverlap::summarise(
            $cached,
            $this->feedIntersections($redis, $cached, $keys)
        );
    }

    private function cachedComparisonSources(Redis $redis, $limited): array
    {
        $fields = ['id', 'input_source', 'source_format', 'url', 'provider', 'name', 'default'];
        $conditions = ['Feed.caching_enabled' => 1];
        if ($limited) {
            $conditions['Feed.lookup_visible'] = 1;
        }
        $feeds = $this->find('all', [
            'recursive' => -1,
            'fields' => $fields,
            'conditions' => $conditions,
        ]);

        if (!$limited) {
            $this->Server = ClassRegistry::init('Server');
            $servers = $this->Server->find('all', [
                'recursive' => -1,
                'fields' => ['id', 'url', 'name'],
                'contain' => [
                    'RemoteOrg' => ['fields' => ['RemoteOrg.id', 'RemoteOrg.name']],
                ],
                'conditions' => ['Server.caching_enabled' => 1],
            ]);
            foreach ($servers as $server) {
                $server['Feed'] = $server['Server'] + [
                    'input_source' => 'network',
                    'source_format' => 'misp',
                    'provider' => $server['RemoteOrg']['name'] ?? null,
                    'org' => $server['RemoteOrg'] ?? null,
                    'default' => false,
                    'is_misp_server' => true,
                ];
                unset($server['Server']);
                $feeds[] = $server;
            }
        }

        $cached = [];
        $keys = [];
        foreach ($feeds as $entry) {
            $source = $entry['Feed'];
            $prefix = empty($source['is_misp_server']) ? 'feed' : 'server';
            $key = 'misp:' . $prefix . '_cache:' . $source['id'];
            $size = $redis->sCard($key);
            if ($size > 0) {
                $entry['Feed']['values'] = $size;
                $cached[] = $entry;
                $keys[] = $key;
            }
        }

        return [$cached, $keys];
    }

    // Yield every unordered pair in row order, including unavailable pairs.
    private function feedIntersections(Redis $redis, array $cached, array $keys): Generator
    {
        $sizes = array_column(array_column($cached, 'Feed'), 'values');
        yield from FeedOverlap::intersections($redis, $keys, $sizes);
    }

    public function importFeeds($feeds, $user, $default = false)
    {
        if (is_string($feeds)) {
            $feeds = json_decode($feeds, true);
        }
        if ($feeds && !isset($feeds[0])) {
            $feeds = array($feeds);
        }
        $results = array('successes' => 0, 'fails' => 0);
        if (empty($feeds)) {
            return $results;
        }
        $knownUrls = array_fill_keys($this->find('column', [
            'fields' => ['Feed.url'],
            'recursive' => -1,
        ]), true);
        foreach ($feeds as $feed) {
            $url = $feed['Feed']['url'] ?? null;
            if (!is_string($url) || trim($url) === '') {
                $results['fails']++;
                continue;
            }
            $url = trim($url);
            if (isset($knownUrls[$url])) {
                continue;
            }
            $feed['Feed']['default'] = $default ? 1 : 0;
            unset($feed['Feed']['id']);
            $feed['Feed']['url'] = $url;
            $feed['Feed']['tag_id'] = 0;
            if (isset($feed['Tag'])) {
                $tagId = $this->Tag->captureTag($feed['Tag'], $user);
                $feed['Feed']['tag_id'] = $tagId ?: 0;
            }
            $this->create();
            if (!$this->save($feed, true, array('name', 'provider', 'url', 'rules', 'source_format', 'fixed_event', 'delta_merge', 'override_ids', 'publish', 'settings', 'tag_id', 'default', 'lookup_visible', 'headers'))) {
                $results['fails']++;
            } else {
                $results['successes']++;
                $knownUrls[$url] = true;
            }
        }
        return $results;
    }

    public function load_default_feeds()
    {
        $user = array('Role' => array('perm_tag_editor' => 1, 'perm_site_admin' => 1));
        $json = file_get_contents(APP . 'files/feed-metadata/defaults.json');
        $this->importFeeds($json, $user, true);
        return true;
    }

    /**
     * How many of the feeds shipped with MISP load_default_feeds() would add:
     * those whose URL no feed here has yet, as importFeeds() matches them.
     *
     * @return array ['shipped' => int, 'missing' => int]
     */
    public function defaultFeedsToLoad()
    {
        $feeds = json_decode(file_get_contents(APP . 'files/feed-metadata/defaults.json'), true) ?: [];
        $knownUrls = array_fill_keys($this->find('column', [
            'fields' => ['Feed.url'],
            'recursive' => -1,
        ]), true);
        $missing = [];
        foreach ($feeds as $feed) {
            $url = $feed['Feed']['url'] ?? null;
            if (is_string($url) && trim($url) !== '' && !isset($knownUrls[trim($url)])) {
                $missing[trim($url)] = true;
            }
        }
        return ['shipped' => count($feeds), 'missing' => count($missing)];
    }

    public function setEnableFeedCachingDefaults()
    {
        $feeds = $this->find('all', array(
            'conditions' => array(
                'Feed.enabled' => 1
            ),
            'recursive' => -1
        ));
        if (empty($feeds)) {
            return true;
        }
        foreach ($feeds as $feed) {
            $feed['Feed']['caching_enabled'] = 1;
            $this->save($feed);
        }
        return true;
    }

    public function getFeedCoverage($id, $source_scope = 'feed', $dataset = 'all')
    {
        $redis = $this->setupRedis();
        if ($redis === false) {
            return 'Could not reach Redis.';
        }
        $this->Server = ClassRegistry::init('Server');
        $feed_conditions = array('Feed.caching_enabled' => 1);
        $server_conditions = array('Server.caching_enabled' => 1);
        if ($source_scope === 'feed') {
            $feed_conditions['NOT'] = array('Feed.id' => $id);
        } else {
            $server_conditions['NOT'] = array('Server.id' => $id);
        }
        if ($dataset !== 'all') {
            if (empty($dataset['Feed'])) {
                $feed_conditions['OR'] = array('Feed.id' => -1);
            } else {
                $feed_conditions['OR'] = array('Feed.id' => $dataset['Feed']);
            }
            if (empty($dataset['Server'])) {
                $server_conditions['OR'] = array('Server.id' => -1);
            } else {
                $server_conditions['OR'] = array('Server.id' => $dataset['Server']);
            }
        }
        $other_feeds = $this->find('list', array(
            'recursive' => -1,
            'conditions' => $feed_conditions,
            'fields' => array('Feed.id', 'Feed.id')
        ));
        $other_servers = $this->Server->find('list', array(
            'recursive' => -1,
            'conditions' => $server_conditions,
            'fields' => array('Server.id', 'Server.id')
        ));
        $feed_element_count = $redis->scard('misp:feed_cache:' . $id);
        $temp_store = RandomTool::random_str(false, 12);
        $params = array('misp:feed_temp:' . $temp_store);
        foreach ($other_feeds as $other_feed) {
            $params[] = 'misp:feed_cache:' . $other_feed;
        }
        foreach ($other_servers as $other_server) {
            $params[] = 'misp:server_cache:' . $other_server;
        }
        if (count($params) != 1 && $feed_element_count > 0) {
            call_user_func_array(array($redis, 'sunionstore'), $params);
            call_user_func_array(array($redis, 'sinterstore'), array('misp:feed_temp:' . $temp_store . '_intersect', 'misp:feed_cache:' . $id, 'misp:feed_temp:' . $temp_store));
            $cardinality_intersect = $redis->scard('misp:feed_temp:' . $temp_store . '_intersect');
            $coverage = round(100 * $cardinality_intersect / $feed_element_count, 2);
            $redis->del('misp:feed_temp:' . $temp_store);
            $redis->del('misp:feed_temp:' . $temp_store . '_intersect');
        } else {
            $coverage = 0;
        }
        return $coverage;
    }

    public function getCachedElements($feedId)
    {
        $redis = $this->setupRedis();
        $cardinality = $redis->sCard('misp:feed_cache:' . $feedId);
        return $cardinality;
    }

    public function getAllCachingEnabledFeeds($feedId, $intersectingOnly = false)
    {
        if ($intersectingOnly) {
            $redis = $this->setupRedis();
        }
        $result['Feed'] = $this->find('all', array(
            'conditions' => array(
                'Feed.id !=' => $feedId,
                'caching_enabled' => 1
            ),
            'recursive' => -1,
            'fields' => array('Feed.id', 'Feed.name', 'Feed.url')
        ));
        $this->Server = ClassRegistry::init('Server');
        $result['Server'] = $this->Server->find('all', array(
            'conditions' => array(
                'caching_enabled' => 1
            ),
            'recursive' => -1,
            'fields' => array('Server.id', 'Server.name', 'Server.url')
        ));
        $scopes = array('Feed', 'Server');
        foreach ($scopes as $scope) {
            foreach ($result[$scope] as $k => $v) {
                $result[$scope][$k] = $v[$scope];
            }
        }
        if ($intersectingOnly) {
            foreach ($scopes as $scope) {
                if (!empty($result[$scope])) {
                    foreach ($result[$scope] as $k => $feed) {
                        $matching = $this->cacheIntersectionSize(
                            $redis,
                            'misp:feed_cache:' . $feedId,
                            'misp:' . lcfirst($scope) . '_cache:' . $feed['id']
                        );
                        if ($matching === 0) {
                            unset($result[$scope][$k]);
                        } else {
                            $result[$scope][$k]['matching_values'] = $matching;
                        }
                    }
                }
            }
        }
        return $result;
    }

    /**
     * How many values two cache sets share, without fetching them.
     *
     * @param Redis $redis
     * @param string $a
     * @param string $b
     * @return int
     */
    private function cacheIntersectionSize($redis, $a, $b)
    {
        try {
            $count = $redis->rawCommand('SINTERCARD', 2, $a, $b);
        } catch (Exception $e) {
            $count = false;
        }
        // SINTERCARD needs Redis 7
        return $count === false ? count($redis->sInter($a, $b)) : (int)$count;
    }

    /**
     * Which cached feeds and servers hold any of the given hashes, and which
     * remote event uuids each of them holds. One round trip for the whole
     * source list: the uuid lookup is keyed by hash alone, so it is read once
     * per hash rather than once per hitting source.
     *
     * @param mixed $redis
     * @param string $prefix
     * @param array $sourceIds
     * @param array $hashes
     * @param bool $matchAll Bypass the membership test, for the empty-value
     *                       call that returns every source.
     * @return array [id => true], [id => [uuid => true]]
     */
    private function __cacheLookup($redis, $prefix, array $sourceIds, array $hashes, $matchAll)
    {
        $pipe = $redis->pipeline();
        foreach ($hashes as $hash) {
            foreach ($sourceIds as $id) {
                $pipe->sismember($prefix . $id, $hash);
            }
            $pipe->smembers($prefix . 'event_uuid_lookup:' . $hash);
        }
        $results = $pipe->exec();

        $hitIds = array();
        $uuids = array();
        $offset = 0;
        foreach ($hashes as $hash) {
            foreach (array_values($sourceIds) as $k => $id) {
                if ($matchAll || !empty($results[$offset + $k])) {
                    $hitIds[$id] = true;
                }
            }
            $offset += count($sourceIds);
            if (!empty($results[$offset])) {
                foreach ($results[$offset] as $entry) {
                    // the lookup set is global, so each entry names its own source
                    list($sourceId, $eventUuid) = explode('/', $entry);
                    $uuids[$sourceId][$eventUuid] = true;
                }
            }
            $offset++;
        }
        return array($hitIds, $uuids);
    }

    public function searchCaches($value, bool $limited = false)
    {
        $hits = array();
        $this->Server = ClassRegistry::init('Server');
        $redis = $this->setupRedis();
        $is_array = true;
        if (!is_array($value)) {
            $is_array = false;
            if ($value === false || $value === null || $value === '') {
                // old behaviour allowed for empty values to return all data
                $value = [false];
            } else {
                $value = [$value];
            }
        }
        $feeds = null;
        $servers = null;
        foreach ($value as $v) {
            $raw = $v;
            if ($v !== false) {
                $v = strtolower(trim($v));
            }
            // the cache is written with whatever casing the publisher used, so a
            // value carrying uppercase has to be tried under both hashes
            $hashes = array(md5($v));
            if ($raw !== false) {
                $hashes[] = md5($raw);
            }
            $hashes = array_values(array_unique($hashes));

            $pipe = $redis->pipeline();
            foreach ($hashes as $hash) {
                $pipe->sismember('misp:feed_cache:combined', $hash);
                $pipe->sismember('misp:server_cache:combined', $hash);
            }
            $inCombined = $pipe->exec();

            $feedHashes = array();
            $serverHashes = array();
            foreach ($hashes as $k => $hash) {
                if ($v === false || !empty($inCombined[$k * 2])) {
                    $feedHashes[] = $hash;
                }
                if (!$limited && ($v === false || !empty($inCombined[$k * 2 + 1]))) {
                    $serverHashes[] = $hash;
                }
            }

            if (!empty($feedHashes)) {
                if ($feeds === null) {
                    $conditions = ['caching_enabled' => 1];
                    if ($limited) {
                        $conditions['lookup_visible'] = 1;
                    }
                    $feeds = $this->find('all', array(
                        'conditions' => $conditions,
                        'recursive' => -1,
                        'fields' => array('Feed.id', 'Feed.name', 'Feed.url', 'Feed.source_format')
                    ));
                }
                list($feedHits, $feedUuids) = $this->__cacheLookup(
                    $redis,
                    'misp:feed_cache:',
                    array_column(array_column($feeds, 'Feed'), 'id'),
                    $feedHashes,
                    $v === false
                );
                foreach ($feeds as $feed) {
                    if (!isset($feedHits[$feed['Feed']['id']])) {
                        continue;
                    }
                    if ($feed['Feed']['source_format'] === 'misp') {
                        $feed['Feed']['uuid'] = isset($feedUuids[$feed['Feed']['id']])
                            ? array_keys($feedUuids[$feed['Feed']['id']])
                            : array();
                        foreach ($feed['Feed']['uuid'] as $uuid) {
                            $feed['Feed']['direct_urls'][] = array(
                                'url' => sprintf(
                                    '%s/feeds/previewEvent/%s/%s',
                                    Configure::read('MISP.baseurl'),
                                    h($feed['Feed']['id']),
                                    h($uuid)
                                ),
                                'name' => __('Event %s', $uuid)
                            );
                        }
                        $feed['Feed']['type'] = 'MISP Feed';
                    } else {
                        $feed['Feed']['type'] = 'Feed';
                        if ($v !== false && $v !== '') {
                            $feed['Feed']['direct_urls'][] = array(
                                'url' => sprintf(
                                    '%s/feeds/previewIndex/%s',
                                    Configure::read('MISP.baseurl'),
                                    h($feed['Feed']['id'])
                                ),
                                'name' => __('Feed %s', $feed['Feed']['id'])
                            );
                        }
                    }
                    if ($is_array) {
                        $hits[$v][] = $feed;
                    } else {
                        $hits[] = $feed;
                    }
                }
            }

            if (!empty($serverHashes)) {
                if ($servers === null) {
                    $servers = $this->Server->find('all', array(
                        'conditions' => array(
                            'caching_enabled' => 1
                        ),
                        'recursive' => -1,
                        'fields' => array('Server.id', 'Server.name', 'Server.url')
                    ));
                }
                list($serverHits, $serverUuids) = $this->__cacheLookup(
                    $redis,
                    'misp:server_cache:',
                    array_column(array_column($servers, 'Server'), 'id'),
                    $serverHashes,
                    $v === false
                );
                foreach ($servers as $server) {
                    if (!isset($serverHits[$server['Server']['id']])) {
                        continue;
                    }
                    $server['Server']['uuid'] = isset($serverUuids[$server['Server']['id']])
                        ? array_keys($serverUuids[$server['Server']['id']])
                        : array();
                    foreach ($server['Server']['uuid'] as $uuid) {
                        $server['Server']['direct_urls'][] = array(
                            'url' => sprintf(
                                '%s/servers/previewEvent/%s/%s',
                                Configure::read('MISP.baseurl'),
                                h($server['Server']['id']),
                                h($uuid)
                            ),
                            'name' => __('Event %s', h($uuid))
                        );
                    }
                    $server['Server']['type'] = 'MISP Server';
                    if ($is_array) {
                        $hits[$v][] = array('Feed' => $server['Server']);
                    } else {
                        $hits[] = array('Feed' => $server['Server']);
                    }
                }
            }
        }
        return $hits;
    }

    /**
     * Download and parse event from feed.
     *
     * @param array $feed
     * @param string $eventUuid
     * @param HttpSocket|null $HttpSocket Null can be for local feed
     * @param bool $permissive
     * @param string|null $error_message
     * @param string|false $fingerprint Set to the key that verified a protected event's signature
     * @return array
     * @throws Exception
     */
    private function downloadAndParseEventFromFeed($feed, $eventUuid, ?HttpSocket $HttpSocket = null, $permissive = false, &$error_message = null, &$fingerprint = false)
    {
        if (!Validation::uuid($eventUuid)) {
            throw new InvalidArgumentException("Given event UUID '$eventUuid' is invalid.");
        }

        $path = $feed['Feed']['url'] . '/' . $eventUuid . '.json';
        $raw_data = $this->feedGetUri($feed, $path, $HttpSocket);

        try {
            $error_message = "Could not parse event JSON with UUID '$eventUuid' from feed";
            $data = JsonTool::decodeArray($raw_data);
            // Parsed: a permissive caller reports this message as the event's error.
            $error_message = null;
            $copy = $data['response'] ?? $data;
            $copy = $copy[0] ?? $copy;
            if (!is_string($copy['Event']['uuid'] ?? null) || !Validation::uuid($copy['Event']['uuid'])) {
                $error_message = __('Event %s from the feed has no valid UUID.', $eventUuid);
                throw new InvalidArgumentException($error_message);
            }
            // A local protected event needs a signature even if the feed copy claims it is not protected.
            if (!empty($copy['Event']['protected']) || $this->isLocalEventProtected($copy['Event']['uuid'])) {
                $path = $feed['Feed']['url'] . '/' . $eventUuid;
                $sig = null;
                try {
                    $exactSig = $this->feedGetUri(
                        $feed,
                        $path . '.v2.asc',
                        $HttpSocket
                    );
                } catch (Exception $e) {
                    $exactSig = null;
                }
                // A host may answer a missing file with an error page
                if (
                    !is_string($exactSig) ||
                    !preg_match('/^[A-Za-z0-9+\/=\s]+$/', $exactSig)
                ) {
                    $exactSig = null;
                    $sig = $this->feedGetUri(
                        $feed,
                        $path . '.asc',
                        $HttpSocket
                    );
                    if (empty($sig)) {
                        $error_message = __('Signature file for protected event %s not found.', $eventUuid);
                        if (!$permissive) {
                            throw new NotFoundException($error_message);
                        }
                    }
                }
                $this->Event = ClassRegistry::init('Event');
                $keys = $this->Event->CryptographicKey;
                $fingerprint = $keys->validateAndCheckLocalProtectedEvent(
                    $raw_data,
                    [],
                    $sig,
                    $copy,
                    $exactSig,
                    sprintf(
                        'feed #%s (%s)',
                        $feed['Feed']['id'] ?? '',
                        $feed['Feed']['name'] ?? ''
                    )
                );
                if (!$fingerprint) {
                    $error_message = __('Protected event %s signature validation failed.', $eventUuid);
                    if (!$permissive) {
                        throw new InvalidInputException($error_message);
                    }
                }
            }
            return $data;
        } catch (Exception $e) {
            throw new Exception($error_message ?? $e->getMessage(), 0, $e);
        }
    }

    /**
     * @param string $uuid
     * @return bool
     */
    private function isLocalEventProtected($uuid)
    {
        $this->Event = ClassRegistry::init('Event');
        return $this->Event->hasAny(['Event.uuid' => $uuid, 'Event.protected' => 1]);
    }

    /**
     * @param array $feed
     * @param string $uri
     * @param HttpSocket|null $HttpSocket Null can be for local feed
     * @return string
     * @throws Exception
     */
    private function feedGetUri($feed, $uri, ?HttpSocket $HttpSocket = null)
    {
        if ($this->isGatheringFeed($feed)) {
            $workspace = $this->gatheringWorkspace($feed);
            $path = substr($uri, strlen($feed['Feed']['url']));
            if (!preg_match('/\A\/(manifest|[0-9a-f-]{36})\.json\z/D', $path)) {
                throw new InvalidArgumentException('Invalid gathering feed resource.');
            }
            return FileAccessTool::readFromFile($workspace->feedDirectory . $path);
        }
        if ($this->isFeedLocal($feed)) {
            $uri = mb_ereg_replace("/\:\/\//", '', $uri);
            if (file_exists($uri)) {
                return FileAccessTool::readFromFile($uri);
            } else {
                throw new Exception("Local file '$uri' doesn't exists.");
            }
        }

        return $this->feedGetUriRemote($feed, $uri, $HttpSocket)->body;
    }

    /**
     * @param array $feed
     * @param string $uri
     * @param HttpSocket $HttpSocket
     * @param string|null $etag
     * @return false|HttpSocketResponse
     * @throws HttpSocketHttpException
     */
    private function feedGetUriRemote(array $feed, $uri, HttpSocket $HttpSocket, $etag = null)
    {
        $request = $this->__createFeedRequest($feed['Feed']['headers']);
        if ($etag) {
            $request['header']['If-None-Match'] = $etag;
        }

        try {
            $response = $this->getFollowRedirect($HttpSocket, $uri, $request);
        } catch (Exception $e) {
            throw new Exception("Fetching the '$uri' failed with exception: {$e->getMessage()}", 0, $e);
        }

        if ($response->code != 200) { // intentionally !=
            throw new HttpSocketHttpException($response, $uri);
        }

        $contentType = $response->getHeader('content-type');
        if ($contentType === 'application/zip') {
            $zipFilePath = FileAccessTool::writeToTempFile($response->body);
            unset($response->body); // cleanup variable to reduce memory usage

            try {
                $response->body = $this->unzipFirstFile($zipFilePath);
            } catch (Exception $e) {
                throw new Exception("Fetching the '$uri' failed: {$e->getMessage()}");
            } finally {
                FileAccessTool::deleteFile($zipFilePath);
            }
        }

        return $response;
    }

    /**
     * It should be possible to use 'redirect' $request attribute, but because HttpSocket contains bug that require
     * certificate for first domain even when redirect to another domain, we need to use own solution.
     *
     * @param HttpSocket $HttpSocket
     * @param string $url
     * @param array $request
     * @param int $iterations
     * @return false|HttpSocketResponse
     * @throws Exception
     */
    private function getFollowRedirect(HttpSocket $HttpSocket, $url, $request, $iterations = 5)
    {
        App::uses('UrlEgressValidator', 'Tools');
        App::uses('CurlClient', 'Tools');

        for ($i = 0; $i < $iterations; $i++) {
            $response = $HttpSocket->get($url, [], $request);
            if (!$response->isRedirect()) {
                return $response;
            }

            // A relative Location used to be passed through unchanged, and
            // trim($location, '=') was never a sanitiser. Resolve it against
            // the current URL and strip CR/LF before it becomes a URL again.
            $target = UrlEgressValidator::resolveLocation($response->getHeader('Location'), $url);
            if ($target === null) {
                throw new Exception("Redirect from $url had no usable Location header.");
            }

            if (UrlEgressValidator::isRedirectAllowed($url, $target)) {
                // Same host, so still the target the admin configured - an
                // internal feed that redirects within itself keeps working,
                // and its headers travel no further than they already did.
                // Resolved anyway, purely so the address can be pinned.
                $hop = UrlEgressValidator::validate($target, UrlEgressValidator::POLICY_RESOLVE_ONLY);
            } else {
                // A different host, chosen by the feed operator or by anyone
                // on the path rather than by the admin. It must be external:
                // whatever the admin authorised, they did not authorise a
                // third party to move MISP onto internal infrastructure.
                $hop = UrlEgressValidator::validate($target, UrlEgressValidator::POLICY_DENY_INTERNAL);
                // Operator-configured feed headers are where Authorization
                // and API keys for commercial feeds live, and the request was
                // built once and replayed at every hop, handing those
                // credentials to whoever the redirect named. Rebuild without.
                $request = $this->__createFeedRequest();
            }

            $HttpSocket = $this->__setupHttpSocket(); // Replace $HttpSocket with fresh instance
            if ($HttpSocket instanceof CurlClient && $hop['pin']) {
                // Connect to the address that was just validated, rather than
                // resolving the name a second time and trusting the answer.
                $port = $hop['port'] ?: ($hop['scheme'] === 'https' ? 443 : 80);
                $HttpSocket->pinHost($hop['host'], $port, $hop['ip']);
            }
            $url = $target;
        }

        throw new Exception("Too many redirects when fetching $url.");
    }

    /**
     * @param array $feed
     * @return bool
     */
    private function isGatheringFeed($feed)
    {
        return ($feed['Feed']['input_source'] ?? null) === 'misp-modules';
    }

    private function sourceManifest(array $feed, ?HttpSocket $HttpSocket = null)
    {
        if ($this->isGatheringFeed($feed)) {
            return JsonTool::decodeArray(FileAccessTool::readFromFile($this->gatheringWorkspace($feed)->feedDirectory . DS . 'manifest.json'));
        }
        return $this->isFeedLocal($feed) ? $this->downloadManifest($feed) : $this->getRemoteManifest($feed, $HttpSocket);
    }

    private function gatheringWorkspace(array $feed)
    {
        $options = GatheringFeedTool::settings($feed['Feed']['settings'] ?? []);
        $key = hash('sha256', json_encode([$feed['Feed']['id'] ?? null, $options]));
        if (!isset($this->gatheringWorkspaces[$key])) {
            $user = $this->gatheringUser;
            if ($user === null) {
                $userId = Configure::read('CurrentUserId');
                if (!$userId) { throw new RuntimeException('An authenticated user is required to generate a gathering feed.'); }
                $user = ClassRegistry::init('User')->getAuthUser($userId);
            }
            if (!is_array($user) || empty($user['id'])) { throw new RuntimeException('Gathering feed user is unavailable.'); }
            $module = ClassRegistry::init('Module');
            $timeout = (int)Configure::read('Plugin.Gathering_generation_timeout') ?: 86400;
            $this->gatheringWorkspaces[$key] = GatheringFeedTool::prepare($module, $options, $user, APP . 'tmp', $timeout);
        }
        return $this->gatheringWorkspaces[$key];
    }

    /** Reuse the existing single-event ingester with an in-memory local connector.
     * No ad hoc Feed row is created, and no manifest-wide JSON/action arrays are loaded.
     */
    private function ingestGatheringFeed(array $feed, array $user, $jobId)
    {
        $workspace = null;
        $counts = ['added' => 0, 'updated' => 0, 'unchanged' => 0, 'blocked' => 0, 'failed' => 0];
        try {
            $this->jobProgress($jobId, 'Generating gathering feed archive.');
            $workspace = $this->gatheringWorkspace($feed);
            $local = $feed;
            $local['Feed']['input_source'] = 'local';
            $local['Feed']['url'] = $workspace->feedDirectory;
            $local['Feed']['delete_local_file'] = 0;
            // This is our private staging directory, independent of user-configured local feed access.
            foreach (new FilesystemIterator($workspace->feedDirectory) as $file) {
                if (!preg_match('/\A([0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12})\.json\z/D', $file->getFilename(), $match)) { continue; }
                try {
                    $event = $this->downloadEventFromFeed($local, $match[1]);
                    if ($event === 'blocked') { ++$counts['blocked']; continue; }
                    if (!is_array($event) || ($event['Event']['uuid'] ?? null) !== $match[1]) {
                        throw new UnexpectedValueException('Gathering event UUID does not match its filename.');
                    }
                    $result = $this->__saveEvent($event, $user);
                    if ($result['result'] === 'No change') { ++$counts['unchanged']; }
                    elseif ($result['result'] === true) { ++$counts[$result['action'] === 'add' ? 'added' : 'updated']; }
                    else { ++$counts['failed']; }
                    unset($event, $result);
                } catch (Exception $e) {
                    ++$counts['failed'];
                    $this->logException('Could not import gathered event ' . $match[1], $e);
                }
            }
            return $counts;
        } finally {
            if ($workspace) { $workspace->close(); }
            $this->gatheringWorkspaces = [];
        }
    }

    private function isFeedLocal($feed)
    {
        return isset($feed['Feed']['input_source']) && $feed['Feed']['input_source'] === 'local';
    }

    /**
     * @param int|null $jobId
     * @param string|null $message
     * @param int|null $progress
     */
    private function jobProgress($jobId = null, $message = null, $progress = null)
    {
        if ($jobId) {
            if (!isset($this->Job)) {
                $this->Job = ClassRegistry::init('Job');
            }
            $this->Job->saveProgress($jobId, $message, $progress);
        }
    }

    /**
     * remove all events tied to a feed. Returns int on success, error message
     * as string on failure
     */
    public function cleanupFeedEvents($user_id, $id)
    {
        $feed = $this->find('first', array(
            'conditions' => array('Feed.id' => $id),
            'recursive' => -1
        ));
        if (empty($feed)) {
            return __('Invalid feed id.');
        }
        if (!in_array($feed['Feed']['source_format'], array('csv', 'freetext'))) {
            return __('Feed has to be either a CSV or a freetext feed for the purging to work.');
        }
        $this->User = ClassRegistry::init('User');
        $user = $this->User->getAuthUser($user_id);
        if (empty($user)) {
            return __('Invalid user id.');
        }
        $conditions = array('Event.info' => $feed['Feed']['name'] . ' feed');
        $this->Event = ClassRegistry::init('Event');
        $events = $this->Event->find('list', array(
            'conditions' => $conditions,
            'fields' => array('Event.id', 'Event.id')
        ));
        $count = count($events);
        foreach ($events as $event_id) {
            $this->Event->delete($event_id);
        }
        $this->Log = ClassRegistry::init('Log');
        $this->Log->create();
        $this->Log->saveOrFailSilently(array(
            'org' => 'SYSTEM',
            'model' => 'Feed',
            'model_id' => $id,
            'email' => $user['email'],
            'action' => 'purge_events',
            'title' => __('Events related to feed %s purged.', $id),
            'change' => null,
        ));
        $feed['Feed']['fixed_event'] = 1;
        $feed['Feed']['event_id'] = 0;
        $this->save($feed);
        return $count;
    }

    /**
     * @param string $zipFile
     * @return string Uncompressed data
     * @throws Exception
     */
    private function unzipFirstFile($zipFile)
    {
        if (!class_exists('ZipArchive')) {
            throw new Exception('ZIP archive decompressing is not supported. ZIP extension is missing in PHP.');
        }

        $zip = new ZipArchive();
        $result = $zip->open($zipFile);
        if ($result !== true) {
            $errorCodes = [
                ZipArchive::ER_EXISTS => 'file already exists',
                ZipArchive::ER_INCONS => 'zip archive inconsistent',
                ZipArchive::ER_INVAL => 'invalid argument',
                ZipArchive::ER_MEMORY => 'malloc failure',
                ZipArchive::ER_NOENT => 'no such file',
                ZipArchive::ER_NOZIP => 'not a zip archive',
                ZipArchive::ER_OPEN => 'can\'t open file',
                ZipArchive::ER_READ => 'read error',
                ZipArchive::ER_SEEK => 'seek error',
            ];
            $message = $errorCodes[$result] ?? 'error ' . $result;
            throw new Exception("Remote server returns ZIP file, that cannot be open ($message)");
        }

        if ($zip->numFiles !== 1) {
            throw new Exception("Remote server returns ZIP file, that contains multiple files.");
        }

        $filename = $zip->getNameIndex(0);
        if ($filename === false) {
            throw new Exception("Remote server returns ZIP file, but there is a problem with reading filename.");
        }

        $stream = $zip->getStream($filename);
        if ($stream === false) {
            $zip->close();
            throw new Exception("Remote server returns ZIP file, that contains '$filename' file, but this file cannot be extracted.");
        }

        $limit = DecompressTool::limit();
        $data = '';
        try {
            while (!feof($stream)) {
                $chunk = fread($stream, 65536);
                if ($chunk === false) {
                    throw new Exception("Remote server returns ZIP file, that contains '$filename' file, but this file cannot be extracted.");
                }
                $data .= $chunk;
                if ($limit && strlen($data) > $limit) {
                    throw new Exception("File '$filename' in the ZIP file returned by the remote server exceeds the maximum allowed size of $limit bytes once decompressed.");
                }
            }
        } finally {
            fclose($stream);
            $zip->close();
        }

        return $data;
    }
}
