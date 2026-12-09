<?php

/**
 * What a server's pull rules can say: the remote /events/index filters a
 * pull sends, with the words the builder shows for them, and the checks
 * that keep a saved url_params from breaking every pull.
 */
class PullRules
{
    /** Keys the remote's /events/index reads from a request body, before 3.0. */
    const READABLE = [
        'all', 'attribute', 'published', 'eventid', 'datefrom', 'dateuntil', 'org', 'eventinfo', 'tag', 'tags',
        'distribution', 'sharinggroup', 'analysis', 'threatlevel', 'email', 'hasproposal', 'timestamp',
        'publishtimestamp', 'publish_timestamp', 'minimal', 'value', 'is_extension', 'is_extended',
        'include_event_tags_fingerprint',
    ];

    /** Keys a 3.0 remote reads besides. */
    const READABLE_3 = ['galaxy', 'pending', 'firstpublished'];

    /** Conditions that make the remote scan every attribute. */
    const HEAVY = ['attribute', 'value', 'all'];

    /**
     * @param string|null $version the remote's MISP version, null when unknown
     * @return string[]
     */
    public static function readableKeys($version)
    {
        if ($version !== null && version_compare($version, '3.0.0', '>=')) {
            return array_merge(self::READABLE, self::READABLE_3);
        }
        return self::READABLE;
    }

    /**
     * The vocabulary, each filter marked with whether a remote of $version reads it.
     *
     * @param string|null $version
     * @return array
     */
    public static function catalogue($version = null)
    {
        $filters = self::filters();
        foreach ($filters as &$filter) {
            $filter['supported'] = $version === null || version_compare($version, $filter['since'], '>=');
        }
        return [
            'groups' => [
                ['id' => 'who', 'label' => __('Creator'), 'icon' => 'misp-icon misp-icon-organisation misp-simple'],
                ['id' => 'content', 'label' => __('Content'), 'icon' => 'fas fa-tag'],
                ['id' => 'time', 'label' => __('Time'), 'icon' => 'far fa-clock'],
                ['id' => 'properties', 'label' => __('Event properties'), 'icon' => 'fas fa-sliders'],
                ['id' => 'sharing', 'label' => __('Sharing'), 'icon' => 'fas fa-share-nodes'],
            ],
            'filters' => $filters,
            'reserved' => self::reserved(),
            'timePresets' => [
                ['value' => '1d', 'label' => __('24h'), 'title' => __('last 24 hours')],
                ['value' => '7d', 'label' => __('7d'), 'title' => __('last 7 days')],
                ['value' => '30d', 'label' => __('30d'), 'title' => __('last 30 days')],
                ['value' => '90d', 'label' => __('90d'), 'title' => __('last 90 days')],
                ['value' => '365d', 'label' => __('1y'), 'title' => __('last year')],
            ],
            'readable' => self::readableKeys($version),
            'everyReadable' => array_merge(self::READABLE, self::READABLE_3),
        ];
    }

    /**
     * What push rules can say: this instance checks them against its own
     * events, on the event's tags (by id) and its creator organisation.
     *
     * @return array
     */
    public static function pushCatalogue()
    {
        $any = ['exclude' => true, 'multi' => true, 'since' => '2.4.0', 'supported' => true];
        return [
            'groups' => [
                ['id' => 'who', 'label' => __('Creator'), 'icon' => 'misp-icon misp-icon-organisation misp-simple'],
                ['id' => 'content', 'label' => __('Content'), 'icon' => 'fas fa-tag'],
            ],
            'filters' => [
                ['id' => 'orgs', 'param' => 'org', 'store' => 'orgs', 'group' => 'who', 'kind' => 'list', 'source' => 'org',
                    'label' => __('Creator organisation'),
                    'help' => __('The organisation that created the event.')] + $any,
                ['id' => 'tags', 'param' => 'tag', 'store' => 'tags', 'group' => 'content', 'kind' => 'list', 'source' => 'tag',
                    'label' => __('Tag'),
                    'help' => __('Tags on the event. A blocked tag also holds back the attributes and reports carrying it.')] + $any,
            ],
            'reserved' => [],
            'timePresets' => [],
            'readable' => ['org', 'tag'],
            'everyReadable' => ['org', 'tag'],
        ];
    }

    /**
     * Why a url_params text cannot be saved, or null when it can.
     *
     * @param mixed $urlParams the text as stored in pull_rules.url_params
     * @return string|null
     */
    public static function urlParamsError($urlParams)
    {
        if ($urlParams === null || $urlParams === '' || $urlParams === []) {
            return null;
        }
        if (is_array($urlParams)) {
            return array_is_list($urlParams) ? __('The additional pull parameters must be a JSON object.') : null;
        }
        if (!is_string($urlParams)) {
            return __('The additional pull parameters must be a JSON object.');
        }
        if (trim($urlParams) === '') {
            return null;
        }
        try {
            $decoded = JsonTool::decode($urlParams);
        } catch (Exception $e) {
            return __('The additional pull parameters are not valid JSON (%s).', $e->getMessage());
        }
        if (!is_array($decoded) || (!empty($decoded) && array_is_list($decoded))) {
            return __('The additional pull parameters must be a JSON object.');
        }
        return null;
    }

    /**
     * Why a pull_rules text cannot be saved, or null when it can.
     *
     * @param string $pullRules
     * @return string|null
     */
    public static function pullRulesError($pullRules)
    {
        if (empty($pullRules)) {
            return null;
        }
        if (!JsonTool::isValid($pullRules)) {
            return __('The pull filter rules must be in valid JSON format.');
        }
        $rules = JsonTool::decode($pullRules);
        return is_array($rules) ? self::urlParamsError($rules['url_params'] ?? null) : null;
    }

    /**
     * @param array $request a pull's /events/index body
     * @return bool
     */
    public static function isHeavy(array $request)
    {
        foreach ($request as $key => $value) {
            $key = strtolower((string)$key);
            if (str_starts_with($key, 'search')) {
                $key = substr($key, 6);
            }
            if (in_array($key, self::HEAVY, true) && $value !== '' && $value !== null && $value !== []) {
                return true;
            }
        }
        return false;
    }

    /**
     * A remote /events/index row (not minimal), as the preview lists it.
     *
     * @param array $row
     * @return array
     */
    public static function previewRow(array $row)
    {
        $event = $row['Event'] ?? $row;
        $tags = [];
        foreach ($row['EventTag'] ?? $event['EventTag'] ?? [] as $eventTag) {
            if (!empty($eventTag['Tag']['name']) && empty($eventTag['Tag']['is_galaxy'])) {
                $tags[] = ['name' => $eventTag['Tag']['name'], 'colour' => $eventTag['Tag']['colour'] ?? null];
            }
        }
        $orgc = $row['Orgc'] ?? $event['Orgc'] ?? [];
        return [
            'uuid' => $event['uuid'] ?? null,
            'info' => $event['info'] ?? '',
            'date' => $event['date'] ?? null,
            'timestamp' => isset($event['timestamp']) ? (int)$event['timestamp'] : null,
            'publish_timestamp' => isset($event['publish_timestamp']) ? (int)$event['publish_timestamp'] : null,
            'Orgc' => ['name' => $orgc['name'] ?? null, 'uuid' => $orgc['uuid'] ?? null],
            'distribution' => isset($event['distribution']) ? (int)$event['distribution'] : null,
            'threat_level_id' => isset($event['threat_level_id']) ? (int)$event['threat_level_id'] : null,
            'analysis' => isset($event['analysis']) ? (int)$event['analysis'] : null,
            'Tag' => array_slice($tags, 0, 8),
        ];
    }

    /**
     * Rows of a picker search over a plain list: prefix matches first, then
     * "contains" from 3 characters, case-insensitive.
     *
     * @param array $list rows
     * @param string $field the field searched
     * @param string $term
     * @param int $limit
     * @return array
     */
    public static function search(array $list, $field, $term, $limit = 20)
    {
        $term = mb_strtolower(trim((string)$term));
        if (mb_strlen($term) < 2) {
            return [];
        }
        $prefix = $contains = [];
        foreach ($list as $row) {
            $position = mb_strpos(mb_strtolower((string)$row[$field]), $term);
            if ($position === 0) {
                $prefix[] = $row;
            } elseif ($position !== false && mb_strlen($term) >= 3) {
                $contains[] = $row;
            }
        }
        usort($prefix, function ($a, $b) use ($field) {
            return strnatcasecmp((string)$a[$field], (string)$b[$field]);
        });
        return array_slice(array_merge($prefix, $contains), 0, $limit);
    }

    /**
     * A galaxy cluster's tag name, read without asking the remote.
     *
     * @param string $tagName misp-galaxy:<type>="<value>"
     * @return array|null [type, value]
     */
    public static function parseClusterTag($tagName)
    {
        if (preg_match('/^misp-galaxy:([^=]+)="(.*)"$/s', (string)$tagName, $m)) {
            return [$m[1], $m[2]];
        }
        return null;
    }

    private static function filters()
    {
        $any = ['exclude' => true, 'multi' => true];
        return [
            ['id' => 'orgs', 'param' => 'org', 'store' => 'orgs', 'group' => 'who', 'kind' => 'list', 'source' => 'org',
                'label' => __('Creator organisation'), 'since' => '2.4.0',
                'help' => __('The organisation that created the event on the remote. Saved by UUID.')] + $any,
            ['id' => 'tags', 'param' => 'tag', 'store' => 'tags', 'group' => 'content', 'kind' => 'list', 'source' => 'tag',
                'label' => __('Tag'), 'since' => '2.4.0',
                'help' => __('Tags on the event or on one of its attributes.')] + $any,
            ['id' => 'and_tags', 'param' => 'tags', 'store' => 'url_params', 'group' => 'content', 'kind' => 'list', 'source' => 'tag',
                'label' => __('Also tagged'), 'since' => '2.4.0',
                'help' => __('A second tag condition: events must match it as well as the Tag rule.')] + $any,
            ['id' => 'galaxy', 'param' => 'galaxy', 'store' => 'url_params', 'group' => 'content', 'kind' => 'list', 'source' => 'galaxy',
                'label' => __('Galaxy cluster'), 'since' => '3.0.0',
                'help' => __('Galaxy clusters attached to the event.')] + $any,
            ['id' => 'eventinfo', 'param' => 'eventinfo', 'store' => 'url_params', 'group' => 'content', 'kind' => 'text',
                'label' => __('Event info contains'), 'since' => '2.4.0', 'placeholder' => 'ransomware',
                'help' => __('Matches anywhere in the event info, ignoring case.')] + $any,
            ['id' => 'eventid', 'param' => 'eventid', 'store' => 'url_params', 'group' => 'content', 'kind' => 'text',
                'label' => __('Specific events'), 'since' => '2.4.0', 'placeholder' => __('Event UUID'),
                'help' => __('Event UUIDs, as they are on the remote.')] + $any,
            ['id' => 'attribute', 'param' => 'attribute', 'store' => 'url_params', 'group' => 'content', 'kind' => 'text',
                'label' => __('Attribute value contains'), 'since' => '2.4.0', 'cost' => 'heavy', 'placeholder' => 'example.com',
                'help' => __('Searches every attribute value on the remote: slow on large instances.')] + $any,
            ['id' => 'value', 'param' => 'value', 'store' => 'url_params', 'group' => 'content', 'kind' => 'text',
                'label' => __('Attribute value is exactly'), 'since' => '2.4.0', 'cost' => 'heavy', 'placeholder' => '198.51.100.7',
                'exclude' => false, 'multi' => false,
                'help' => __('An exact attribute value on the remote.')],
            ['id' => 'timestamp', 'param' => 'timestamp', 'store' => 'url_params', 'group' => 'time', 'kind' => 'time',
                'label' => __('Changed'), 'since' => '2.4.0',
                'help' => __('Last change of the event on the remote.')],
            ['id' => 'publish_timestamp', 'param' => 'publish_timestamp', 'store' => 'url_params', 'group' => 'time', 'kind' => 'time',
                'label' => __('Published'), 'since' => '2.4.0', 'aliases' => ['publishtimestamp'],
                'help' => __('Last publication of the event on the remote.')],
            ['id' => 'firstpublished', 'param' => 'firstpublished', 'store' => 'url_params', 'group' => 'time', 'kind' => 'time',
                'label' => __('First published'), 'since' => '3.0.0',
                'help' => __('First publication of the event on the remote.')],
            ['id' => 'date', 'param' => ['datefrom', 'dateuntil'], 'store' => 'date', 'group' => 'time', 'kind' => 'date',
                'label' => __('Event date'), 'since' => '2.4.0',
                'help' => __('The date set on the event, from and/or until a day.')],
            ['id' => 'threatlevel', 'param' => 'threatlevel', 'store' => 'url_params', 'group' => 'properties', 'kind' => 'enum',
                'label' => __('Threat level'), 'since' => '2.4.0', 'options' => [
                    ['value' => '1', 'label' => __('High')], ['value' => '2', 'label' => __('Medium')],
                    ['value' => '3', 'label' => __('Low')], ['value' => '4', 'label' => __('Undefined')],
                ]] + $any,
            ['id' => 'analysis', 'param' => 'analysis', 'store' => 'url_params', 'group' => 'properties', 'kind' => 'enum',
                'label' => __('Analysis'), 'since' => '2.4.0', 'options' => [
                    ['value' => '0', 'label' => __('Initial')], ['value' => '1', 'label' => __('Ongoing')],
                    ['value' => '2', 'label' => __('Completed')],
                ]] + $any,
            ['id' => 'hasproposal', 'param' => 'hasproposal', 'store' => 'url_params', 'group' => 'properties', 'kind' => 'bool',
                'label' => __('Proposals'), 'since' => '2.4.0', 'options' => [
                    ['value' => '1', 'label' => __('Has proposals')], ['value' => '0', 'label' => __('No proposals')],
                ]],
            ['id' => 'is_extension', 'param' => 'is_extension', 'store' => 'url_params', 'group' => 'properties', 'kind' => 'bool',
                'label' => __('Extension'), 'since' => '2.4.0', 'options' => [
                    ['value' => '1', 'label' => __('Extends another event')], ['value' => '0', 'label' => __('Not an extension')],
                ]],
            ['id' => 'is_extended', 'param' => 'is_extended', 'store' => 'url_params', 'group' => 'properties', 'kind' => 'bool',
                'label' => __('Extended'), 'since' => '2.4.0', 'options' => [
                    ['value' => '1', 'label' => __('Has extensions')], ['value' => '0', 'label' => __('No extensions')],
                ]],
            ['id' => 'distribution', 'param' => 'distribution', 'store' => 'url_params', 'group' => 'sharing', 'kind' => 'enum',
                'label' => __('Distribution'), 'since' => '2.4.0', 'help' => __('As set on the remote.'), 'options' => [
                    ['value' => '0', 'label' => __('Your organisation only')], ['value' => '1', 'label' => __('This community only')],
                    ['value' => '2', 'label' => __('Connected communities')], ['value' => '3', 'label' => __('All communities')],
                    ['value' => '4', 'label' => __('Sharing group')],
                ]] + $any,
            ['id' => 'sharinggroup', 'param' => 'sharinggroup', 'store' => 'url_params', 'group' => 'sharing', 'kind' => 'list', 'source' => 'sharinggroup',
                'label' => __('Sharing group'), 'since' => '2.4.0',
                'help' => __('Sharing groups as the remote names them.')] + $any,
        ];
    }

    private static function reserved()
    {
        $replaced = __('The pull pages through the index itself: this value is replaced.');
        return [
            'published' => ['code' => 'forced', 'message' => __('A pull always asks for published events: this value is replaced by 1.')],
            'minimal' => ['code' => 'forced', 'message' => __('A pull always asks for the minimal index: this value is replaced.')],
            'include_event_tags_fingerprint' => ['code' => 'forced', 'message' => __('Set by the pull itself for internal servers.')],
            'page' => ['code' => 'pagination', 'message' => $replaced],
            'limit' => ['code' => 'pagination', 'message' => $replaced],
            'sort' => ['code' => 'pagination', 'message' => $replaced],
            'direction' => ['code' => 'pagination', 'message' => $replaced],
            'order' => ['code' => 'pagination', 'message' => __('Reorders the pages the pull reads: events can be skipped or read twice.')],
            'email' => ['code' => 'not_offered', 'message' => __('Matches the event creator\'s email: on the remote the sync user only sees its own.')],
            'all' => ['code' => 'not_offered', 'message' => __('Searches every attribute and event field on the remote. Kept, but slow on large instances: prefer "Attribute value contains".')],
            'pending' => ['code' => 'not_offered', 'message' => __('Changes pending: events edited since their last publication. Rarely what a pull wants.')],
            'date' => ['code' => 'html_only', 'message' => __('Only read from an index URL, never from a pull. Use Event date (datefrom / dateuntil).')],
        ];
    }
}
