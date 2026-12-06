<?php
App::uses('AppController', 'Controller');
App::uses('Xml', 'Utility');
App::uses('GalaxyColour', 'Tools');
App::uses('ExtensionEventColour', 'Tools');
App::uses('ValueLabelPriority', 'Tools/ValueIntelligence');
App::uses('EventOverviewTool', 'Tools/EventOverview');
App::uses('EventObjectViewsTool', 'Tools/EventOverview');
App::uses('EventContextTool', 'Tools/EventOverview');
App::uses('EventMatrixTool', 'Tools/EventOverview');
App::uses('EventSeenTimelineTool', 'Tools/EventOverview');
App::uses('GalaxyMatrixLayout', 'Tools');
App::uses('SyncTool', 'Tools');
App::uses('EventDateStrip', 'Tools');

/**
 * @property Event $Event
 * @property User $User
 */
class EventsController extends AppController
{
    public $helpers = array('Event');

    public $components = array(
        'RequestHandler',
    );

    public $paginate = array(
        'limit' => 60,
        'maxLimit' => 9999, // LATER we will bump here on a problem once we have more than 9999 events <- no we won't, this is the max a user can view/page.
        'order' => array(
            'Event.timestamp' => 'DESC'
        ),
        'contain' => array(
            'Org' => array('fields' => array('id', 'name', 'uuid')),
            'Orgc' => array('fields' => array('id', 'name', 'uuid')),
            'SharingGroup' => array('fields' => array('id', 'name', 'uuid'))
        )
    );

    /**
     * The index's Event date filter: from, to, and the keys of its
     * conditions in the paginate conditions, which the date strip leaves out.
     *
     * @var array|null
     */
    private $eventDateFilter = null;

    // private
    const ACCEPTED_FILTERING_NAMED_PARAMS = array(
        'sort', 'direction', 'focus', 'extended', 'is_extended', 'overrideLimit', 'filterColumnsOverwrite', 'attributeFilter', 'page',
        'searchFor', 'proposal', 'correlation', 'warning', 'deleted', 'includeRelatedTags', 'includeDecayScore', 'distribution',
        'taggedAttributes', 'galaxyAttachedAttributes', 'objectType', 'attributeType', 'feed', 'server', 'toIDS',
        'sighting', 'includeSightingdb', 'warninglistId', 'correlationId', 'email', 'eventid', 'datefrom', 'dateuntil'
    );

    // private
    const DEFAULT_FILTERING_RULE = array(
        'searchFor' => '',
        'attributeFilter' => 'all',
        'proposal' => 0,
        'correlation' => 0,
        'warning' => 0,
        'deleted' => 0,
        'includeRelatedTags' => 0,
        'includeDecayScore' => 0,
        'toIDS' => 0,
        'feed' => 0,
        'server' => 0,
        'distribution' => array(0, 1, 2, 3, 4, 5),
        'sighting' => 0,
        'taggedAttributes' => '',
        'galaxyAttachedAttributes' => '',
        'warninglistId' => '',
        'correlationId' => '',
    );

    // private
    const DEFAULT_HIDDEN_INDEX_COLUMNS = [
        'is_extension',
        'timestamp',
        'publish_timestamp'
    ];

    // Overmind's table shows and sorts by the last change.
    const OVERMIND_HIDDEN_INDEX_COLUMNS = [
        'is_extension',
        'publish_timestamp',
        'owner_org',
        'creator_user'
    ];

    public function beforeFilter()
    {
        parent::beforeFilter();

        $this->Security->unlockedActions[] = 'viewEventAttributes';
        // Posted by hand-built AJAX (the UiBeta publish toggle, the collections
        // panel, the Overmind tag/galaxy/relationship modals, the pivot
        // explorer), which sends the CSRF token as a header. None of them
        // take body fields a form hash would protect - they post a JSON
        // document
        $this->_csrfTokenHeaderOnly([
            'publish', 'unpublish', 'restSearch', 'getEventTimeline',
            'editEventTags', 'editEventGalaxies',
            'editEventTagRelationships', 'editEventGalaxyRelationships',
            'getEventGraphReferences','getEventGraphTags','getEventGraphGeneric',
            'correlatedAttributes', 'correlationCounts', 'cardElements',
            'taggedEvents', 'saveEnrichment', 'graph',
        ]);

        if (in_array($this->request->action, ['checkLocks', 'getDistributionGraph'], true)) {
            $this->Security->doNotGenerateToken = true;
        }

        if (Configure::read('Plugin.CustomAuth_enable') && in_array($this->request->action, ['saveFreeText'], true)) {
            $this->Security->csrfCheck = false;
        }
    }

    /**
     * @param string $value
     * @return array[]
     */
    private function __filterOnAttributeValue($value)
    {
        // dissect the value
        $include = array();
        $exclude = array();
        $includeIDs = [];
        $excludeIDs = [];
        if (!empty($value)) {
            if (!is_array($value)) {
                $pieces = explode('|', mb_strtolower($value));
            } else {
                $pieces = $value;
            }

            foreach ($pieces as $piece) {
                if ($piece[0] === '!') {
                    $exclude[] =  '%' . substr($piece, 1) . '%';
                } else {
                    $include[] = "%$piece%";
                }
            }

            if (!empty($include)) {
                $includeConditions = [];
                foreach ($include as $i) {
                    $includeConditions['OR'][] = array('Attribute.value1 LIKE' => $i);
                    $includeConditions['OR'][] = array('Attribute.value2 LIKE' => $i);
                }

                $includeIDs = $this->Event->Attribute->fetchAttributes($this->Auth->user(), array(
                    'conditions' => $includeConditions,
                    'flatten' => true,
                    'event_ids' => true,
                    'list' => true,
                ));
            }

            if (!empty($exclude)) {
                $excludeConditions = [];
                foreach ($exclude as $e) {
                    $excludeConditions['OR'][] = array('Attribute.value1 LIKE' => $e);
                    $excludeConditions['OR'][] = array('Attribute.value2 LIKE' => $e);
                }

                $excludeIDs = $this->Event->Attribute->fetchAttributes($this->Auth->user(), array(
                    'conditions' => $excludeConditions,
                    'flatten' => true,
                    'event_ids' => true,
                    'list' => true,
                ));
            }
        }
        // return -1 as the only value in includedIDs if both arrays are empty. This will mean that no events will be shown if there was no hit
        if (empty($includeIDs) && empty($excludeIDs)) {
            $includeIDs[] = -1;
        }
        return array($includeIDs, $excludeIDs);
    }

    /**
     * Labels and styles for the org, tag, galaxy and sharing group values the
     * URL filters on.
     *
     * @param array $passedArgs
     * @return array kind => value => {value, label, style}
     */
    private function __indexFilterLabels(array $passedArgs)
    {
        $values = [];
        foreach (['org', 'tag', 'tags', 'galaxy', 'sharinggroup'] as $kind) {
            $raw = $passedArgs['search' . $kind] ?? null;
            if ($raw === null || $raw === '') {
                continue;
            }
            $pieces = is_array($raw) ? $raw : preg_split('/[|&]/', (string)$raw);
            foreach ($pieces as $piece) {
                $piece = ltrim(trim((string)$piece), '!');
                if ($piece !== '') {
                    $values[$kind][] = $piece;
                }
            }
        }
        if (empty($values)) {
            return ['org' => [], 'tag' => [], 'tags' => [], 'galaxy' => [], 'sharinggroup' => []];
        }
        App::uses('IndexPicker', 'Tools');
        $labels = IndexPicker::resolve($this->Auth->user(), $values);
        // searchtags is a second, independent tag filter the index ANDs with searchtag
        $labels['tags'] = empty($values['tags']) ? [] : IndexPicker::resolve($this->Auth->user(), ['tag' => $values['tags']])['tag'];
        return $labels;
    }

    /**
     * Event-level cluster filter: any of the included cluster tags, none of
     * the excluded ones, as semi-joins on event_tags.
     *
     * @param array $pieces cluster tag names, `!` to exclude
     * @return array|false conditions, false when nothing included resolves
     */
    private function __galaxyFilterConditions(array $pieces)
    {
        $include = $exclude = [];
        foreach ($pieces as $piece) {
            $piece = trim((string)$piece);
            if ($piece === '' || $piece === '!') {
                continue;
            }
            if ($piece[0] === '!') {
                $exclude[] = substr($piece, 1);
            } else {
                $include[] = $piece;
            }
        }
        $idsFor = function (array $names) {
            if (empty($names)) {
                return [];
            }
            return array_map('intval', $this->Event->EventTag->Tag->find('column', [
                'conditions' => ['Tag.name' => array_values(array_unique($names))],
                'fields' => ['Tag.id'],
            ]));
        };
        $table = $this->Event->EventTag->table;
        $semiJoin = function (array $tagIds, $operator) use ($table) {
            return sprintf(
                'Event.id %s (SELECT %s.event_id FROM %s WHERE %s.tag_id IN (%s))',
                $operator,
                $table,
                $table,
                $table,
                implode(',', $tagIds)
            );
        };
        $conditions = [];
        if (!empty($include)) {
            $includeIds = $idsFor($include);
            if (empty($includeIds)) {
                return false;
            }
            $conditions[] = $semiJoin($includeIds, 'IN');
        }
        $excludeIds = $idsFor($exclude);
        if (!empty($excludeIds)) {
            $conditions[] = $semiJoin($excludeIds, 'NOT IN');
        }
        return $conditions;
    }

    /**
     * @param string|array $value
     * @return array Event ID that match filter
     */
    private function __quickFilter($value)
    {
        if (!is_array($value)) {
            $value = array($value);
        }
        $values = array();
        foreach ($value as $v) {
            $values[] = '%' . mb_strtolower($v) . '%';
        }

        // get all of the attributes that have a hit on the search term, in either the value or the comment field
        // This is not perfect, the search will be case-insensitive, but value1 and value2 are searched separately. lower() doesn't seem to work on virtualfields
        $subconditions = array();
        foreach ($values as $v) {
            $subconditions[] = array('Attribute.value1 LIKE' => $v);
            $subconditions[] = array('Attribute.value2 LIKE' => $v);
            $subconditions[] = array('Attribute.comment LIKE' => $v);
        }
        $conditions = [
            'AND' => [
                'OR' => $subconditions,
                'Attribute.deleted' => 0,
            ]
        ];
        $result = $this->Event->Attribute->fetchAttributes($this->Auth->user(), array(
            'conditions' => $conditions,
            'flatten' => 1,
            'event_ids' => true,
            'list' => true,
        ));

        // we now have a list of event IDs that match on an attribute level, and the user can see it. Let's also find all of the events that match on other criteria!
        // What is interesting here is that we no longer have to worry about the event's releasability. With attributes this was a different case,
        // because we might run into a situation where a user can see an event but not a specific attribute
        // returning a hit on such an attribute would allow users to enumerate hidden attributes
        // For anything beyond this point the default pagination restrictions will apply!

        // First of all, there are tags that might be interesting for us
        $subconditions = array();
        foreach ($values as $v) {
            $subconditions[] = array('lower(name) LIKE' => $v);
        }
        $tags = $this->Event->EventTag->Tag->find('all', array(
            'conditions' => $subconditions,
            'fields' => array('id'),
            'contain' => array('EventTag' => ['fields' => 'event_id']),
        ));
        foreach ($tags as $tag) {
            foreach ($tag['EventTag'] as $eventTag) {
                if (!in_array($eventTag['event_id'], $result)) {
                    $result[] = $eventTag['event_id'];
                }
            }
        }
        if (!empty($tags)) {
            $attributeTagged = $this->Event->visibleAttributeTagEventIds(
                $this->Auth->user(),
                Hash::extract($tags, '{n}.Tag.id')
            );
            foreach ($attributeTagged as $eventId) {
                if (!in_array($eventId, $result)) {
                    $result[] = $eventId;
                }
            }
        }

        // Finally, let's search on the event metadata!
        $subconditions = array();
        foreach ($values as $v) {
            $subconditions[] = array('lower(name) LIKE' => $v);
        }
        $orgs = $this->Event->Org->find('column', array(
            'conditions' => $subconditions,
            'fields' => array('Org.id')
        ));

        $conditions = empty($result) ? [] : ['NOT' => ['id' => $result]]; // Do not include events that we already found
        foreach ($values as $v) {
            $conditions['OR'][] = array('lower(info) LIKE' => $v);
            $conditions['OR'][] = array('lower(uuid) LIKE' => $v);
        }
        if (!empty($orgs)) {
            $conditions['OR']['orgc_id'] = $orgs;
        }
        $otherEvents = $this->Event->find('column', array(
            'fields' => array('Event.id'),
            'conditions' => $conditions,
        ));
        foreach ($otherEvents as $eventId) {
            $result[] = $eventId;
        }
        return $result;
    }

    /**
     * @param array $passedArgs
     * @param string $urlparams
     * @param bool $nothing True when nothing should be fetched from database
     * @return array
     */
    private function __setIndexFilterConditions(array $passedArgs, &$urlparams, &$nothing = false)
    {
        $passedArgsArray = array();
        foreach ($passedArgs as $k => $v) {
            if (substr($k, 0, 6) !== 'search') {
                continue;
            }
            if (!is_array($v)) {
                if ($urlparams != "") {
                    $urlparams .= "/";
                }
                $urlparams .= $k . ":" . $v;
            }
            $searchTerm = strtolower(substr($k, 6));
            switch ($searchTerm) {
                case 'all':
                    if (!empty($v)) {
                        $this->paginate['conditions']['AND'][] = array('Event.id' => $this->__quickFilter($v));
                    }
                    break;
                case 'attribute':
                    $event_id_arrays = $this->__filterOnAttributeValue($v);
                    if (!empty($event_id_arrays[0])) {
                        $this->paginate['conditions']['AND'][] = array('Event.id' => $event_id_arrays[0]);
                    }
                    if (!empty($event_id_arrays[1])) {
                        $this->paginate['conditions']['AND'][] = array('Event.id !=' => $event_id_arrays[1]);
                    }
                    break;
                case 'published':
                    if ($v === 2 || $v === '2') { // both
                        continue 2;
                    }
                    if (is_array($v) && in_array(0, $v) && in_array(1, $v)) {
                        continue 2; // both
                    }
                    $this->paginate['conditions']['AND'][] = array('Event.published' => $v);
                    break;
                case 'hasproposal':
                    if ($v === 2 || $v === '2') { // both
                        continue 2;
                    }
                    // = FALSE rather than = 0: the column is boolean on PostgreSQL, and both engines take the keyword.
                    $proposalQuery = "exists (select id, deleted from shadow_attributes where shadow_attributes.event_id = Event.id and shadow_attributes.deleted = FALSE)";
                    if ($v == 0) {
                        $proposalQuery = 'not ' . $proposalQuery;
                    }
                    $this->paginate['conditions']['AND'][] = $proposalQuery;
                    break;
                case 'eventid':
                    if ($v == "") {
                        continue 2;
                    }
                    $pieces = is_array($v) ? $v : explode('|', $v);
                    $eventidConditions = array();
                    foreach ($pieces as $piece) {
                        $piece = trim($piece);
                        if ($piece[0] === '!') {
                            if (strlen($piece) === 37) {
                                $eventidConditions['NOT']['uuid'][] = substr($piece, 1);
                            } else {
                                $eventidConditions['NOT']['id'][] = substr($piece, 1);
                            }
                        } else {
                            if (strlen($piece) === 36) {
                                $eventidConditions['OR']['uuid'][] = $piece;
                            } else {
                                $eventidConditions['OR']['id'][] = $piece;
                            }
                        }
                    }
                    foreach ($eventidConditions as $operator => $conditionForOperator) {
                        foreach ($conditionForOperator as $conditionKey => $conditionValue) {
                            $lookupKey = 'Event.' . $conditionKey;
                            if ($operator === 'NOT') {
                                $lookupKey = $lookupKey . ' !=';
                            }
                            $this->paginate['conditions']['AND'][] = array($lookupKey => $conditionValue);
                        }
                    }
                    break;
                case 'datefrom':
                    if ($v == "") {
                        continue 2;
                    }
                    $this->paginate['conditions']['AND'][] = array('Event.date >=' => $v);
                    break;
                case 'dateuntil':
                    if ($v == "") {
                        continue 2;
                    }
                    $this->paginate['conditions']['AND'][] = array('Event.date <=' => $v);
                    break;
                case 'date':
                    // A period [from, to] (the Event date strip) or a "since".
                    $range = is_array($v) ? array_values($v) : [$v];
                    $from = EventDateStrip::day($range[0] ?? '');
                    $to = EventDateStrip::day($range[1] ?? '');
                    if ($from === null && $to === null) {
                        continue 2;
                    }
                    $this->eventDateFilter = ['from' => $from, 'to' => $to, 'keys' => []];
                    foreach (['>=' => $from, '<=' => $to] as $operator => $day) {
                        if ($day !== null) {
                            $this->paginate['conditions']['AND'][] = ['Event.date ' . $operator => $day];
                            $this->eventDateFilter['keys'][] = array_key_last($this->paginate['conditions']['AND']);
                        }
                    }
                    break;
                case 'timestamp':
                    if ($v == "") {
                        continue 2;
                    }
                    if (is_array($v) && isset($v[0]) && isset($v[1])) {
                        if (!is_int($v[0])) {
                            $v[0] = $this->Event->resolveTimeDelta($v[0]);
                        }
                        if (!is_int($v[1])) {
                            $v[1] = $this->Event->resolveTimeDelta($v[1]);
                        }
                        $this->paginate['conditions']['AND'][] = array('Event.timestamp >=' => $v[0]);
                        $this->paginate['conditions']['AND'][] = array('Event.timestamp <=' => $v[1]);
                    } else {
                        if (!is_int($v)) {
                            $v = $this->Event->resolveTimeDelta($v);
                        }
                        $this->paginate['conditions']['AND'][] = array('Event.timestamp >=' => $v);
                    }
                    break;
                case 'publish_timestamp':
                case 'publishtimestamp':
                    if ($v == "") {
                        continue 2;
                    }
                    if (is_array($v) && isset($v[0]) && isset($v[1])) {
                        if (!is_int($v[0])) {
                            $v[0] = $this->Event->resolveTimeDelta($v[0]);
                        }
                        if (!is_int($v[1])) {
                            $v[1] = $this->Event->resolveTimeDelta($v[1]);
                        }
                        $this->paginate['conditions']['AND'][] = array('Event.publish_timestamp >=' => $v[0]);
                        $this->paginate['conditions']['AND'][] = array('Event.publish_timestamp <=' => $v[1]);
                    } else {
                        if (!is_int($v)) {
                            $v = $this->Event->resolveTimeDelta($v);
                        }
                        $this->paginate['conditions']['AND'][] = array('Event.publish_timestamp >=' => $v);
                    }
                    break;
                case 'org':
                    if ($v == "" || !Configure::read('MISP.showorg')) {
                        continue 2;
                    }

                    $this->Event->Org->virtualFields = [
                        'upper_name' => 'UPPER(name)',
                        'lower_uuid' => 'LOWER(uuid)',
                    ];
                    $orgs = array_column($this->Event->Org->find('all', [
                        'fields' => ['Org.id', 'Org.upper_name', 'Org.lower_uuid'],
                        'recursive' => -1,
                    ]), 'Org');
                    $this->Event->Org->virtualFields = [];
                    $orgByName = array_column($orgs, 'id', 'upper_name');
                    $orgByUuid = array_column($orgs, 'id', 'lower_uuid');
                    // if the first character is '!', search for NOT LIKE the rest of the string (excluding the '!' itself of course)
                    $pieces = is_array($v) ? $v : explode('|', $v);
                    $test = array();
                    foreach ($pieces as $piece) {
                        if ($piece[0] === '!') {
                            $piece = substr($piece, 1); // remove `!` char
                            if (is_numeric($piece)) {
                                $orgId = $piece;
                            } else if (Validation::uuid($piece)) {
                                $orgId = isset($orgByUuid[$piece]) ? $orgByUuid[$piece] : null;
                            } else {
                                $orgName = mb_strtoupper($piece);
                                $orgId = isset($orgByName[$orgName]) ? $orgByName[$orgName] : null;
                            }
                            if ($orgId) {
                                $this->paginate['conditions']['AND'][] = array('Event.orgc_id !=' => $orgId);
                            }
                        } else {
                            if (is_numeric($piece)) {
                                $test['OR'][] = array('Event.orgc_id' => $piece);
                            } else {
                                if (Validation::uuid($piece)) {
                                    $orgId = isset($orgByUuid[$piece]) ? $orgByUuid[$piece] : null;
                                } else {
                                    $orgName = mb_strtoupper($piece);
                                    $orgId = isset($orgByName[$orgName]) ? $orgByName[$orgName] : null;
                                }
                                if ($orgId) {
                                    $test['OR'][] = array('Event.orgc_id' => $orgId);
                                } else {
                                    $nothing = true;
                                }
                            }
                        }
                    }
                    $this->paginate['conditions']['AND'][] = $test;
                    break;
                case 'sharinggroup':
                    $pieces = explode('|', $v);
                    $test = array();
                    foreach ($pieces as $piece) {
                        if ($piece[0] === '!') {
                            $this->paginate['conditions']['AND'][] = array('Event.sharing_group_id !=' => substr($piece, 1));
                        } else {
                            $test['OR'][] = array('Event.sharing_group_id' => $piece);
                        }
                    }
                    if (!empty($test)) {
                        $this->paginate['conditions']['AND'][] = $test;
                    }
                    break;
                case 'eventinfo':
                    if ($v == "") {
                        continue 2;
                    }
                    // if the first character is '!', search for NOT LIKE the rest of the string (excluding the '!' itself of course)
                    $pieces = explode('|', $v);
                    $test = array();
                    foreach ($pieces as $piece) {
                        if ($piece === '') {
                            continue; // an empty component, e.g. from "a||b", matches nothing and has no first character
                        }
                        if ($piece[0] === '!') {
                            $this->paginate['conditions']['AND'][] = array('lower(Event.info) NOT LIKE' => '%' . mb_strtolower(substr($piece, 1)) . '%');
                        } else {
                            $test['OR'][] = array('lower(Event.info) LIKE' => '%' . mb_strtolower($piece) . '%');
                        }
                    }
                    if (!empty($test)) {
                        $this->paginate['conditions']['AND'][] = $test;
                    }
                    break;
                case 'tag':
                case 'tags':
                    if (!$v || !Configure::read('MISP.tagging') || $v === 0) {
                        continue 2;
                    }
                    $pieces = is_array($v) ? $v : explode('|', $v);
                    $isANDed = false;
                    if (count($pieces) == 1 && strpos($pieces[0], '&') !== false) {
                        $pieces = explode('&', $pieces[0]);
                        $isANDed = count($pieces) > 1;
                    }
                    $filterString = "";
                    $expectOR = false;
                    $tagRules = [];
                    foreach ($pieces as $piece) {
                        if ($piece[0] === '!') {
                            if (is_numeric(substr($piece, 1))) {
                                $conditions = array('Tag.id' => substr($piece, 1));
                            } else {
                                $conditions = array('Tag.name' => substr($piece, 1));
                            }
                            $tagName = $this->Event->EventTag->Tag->find('first', array(
                                'conditions' => $conditions,
                                'fields' => array('id', 'name'),
                                'recursive' => -1,
                            ));

                            if (empty($tagName)) {
                                if ($filterString != "") {
                                    $filterString .= "|";
                                }
                                $filterString .= '!' . $piece;
                                continue;
                            }
                            $tagRules['block'][] = $tagName['Tag']['id'];
                            if ($filterString != "") {
                                $filterString .= "|";
                            }
                            $filterString .= '!' . $tagName['Tag']['name'];
                        } else {
                            $expectOR = true;
                            if (is_numeric($piece)) {
                                $conditions = array('Tag.id' => $piece);
                            } else {
                                $conditions = array('Tag.name' => $piece);
                            }
                            $tagName = $this->Event->EventTag->Tag->find('first', array(
                                'conditions' => $conditions,
                                'fields' => array('id', 'name'),
                                'recursive' => -1,
                            ));
                            if (empty($tagName)) {
                                if ($filterString != "") {
                                    $filterString .= "|";
                                }
                                $filterString .= $piece;
                                continue;
                            }
                            $tagRules['include'][] = $tagName['Tag']['id'];
                            if ($filterString != "") {
                                $filterString .= "|";
                            }
                            $filterString .= $tagName['Tag']['name'];
                        }
                    }

                    if (!empty($tagRules['block'])) {
                        $block = $this->Event->EventTag->find('column', array(
                            'conditions' => array('EventTag.tag_id' => $tagRules['block']),
                            'fields' => ['EventTag.event_id'],
                        ));
                        if (!empty($block)) {
                            $this->paginate['conditions']['AND'][] = 'Event.id NOT IN (' . implode(",", $block) . ')';
                        }
                    }

                    if (!empty($tagRules['include'])) {
                        if ($isANDed) {
                            $include = $this->Event->EventTag->find('column', array(
                                'conditions' => ['EventTag.tag_id' => $tagRules['include']],
                                'fields' => ['EventTag.event_id'],
                                'group' => ['EventTag.event_id'],
                                'having' => ['COUNT(*) =' => count($tagRules['include'])],
                            ));
                        } else {
                            $include = $this->Event->EventTag->find('column', array(
                                'conditions' => array('EventTag.tag_id' => $tagRules['include']),
                                'fields' => ['EventTag.event_id'],
                            ));
                            $includeAttr = $this->Event->visibleAttributeTagEventIds(
                                $this->Auth->user(), $tagRules['include']
                            );
                            $include = array_unique(array_merge($include, $includeAttr));
                        }
                        if (!empty($include)) {
                            $this->paginate['conditions']['AND'][] = 'Event.id IN (' . implode(",", $include) . ')';
                        } else {
                            $nothing = true;
                        }
                    } else if ($expectOR) {
                        // If we have a list of OR-d arguments, we expect to end up with a list of allowed event IDs
                        // If we don't however, it means that none of the tags was found. To prevent displaying the entire event index in this case:
                        $nothing = true;
                    }

                    $v = $filterString;
                    break;
                case 'galaxy':
                    if ($v === '' || !Configure::read('MISP.tagging')) {
                        continue 2;
                    }
                    $include = [];
                    $block = [];
                    foreach (is_array($v) ? $v : explode('|', $v) as $piece) {
                        if ($piece === '' || $piece === '!') {
                            continue;
                        }
                        if ($piece[0] === '!') {
                            $block[] = substr($piece, 1);
                        } else {
                            $include[] = $piece;
                        }
                    }
                    if (!empty($block)) {
                        $blockIds = $this->__eventIdsTaggedWithGalaxy($block);
                        if (!empty($blockIds)) {
                            $this->paginate['conditions']['AND'][] = ['NOT' => ['Event.id' => $blockIds]];
                        }
                    }
                    if (!empty($include)) {
                        $includeIds = $this->__eventIdsTaggedWithGalaxy($include);
                        if (!empty($includeIds)) {
                            $this->paginate['conditions']['AND'][] = ['Event.id' => $includeIds];
                        } else {
                            $nothing = true;
                        }
                    }
                    break;
                case 'email':
                    if ($v == "") {
                        continue 2;
                    }

                    if (!$this->_isSiteAdmin()) {
                        // Own events, or for org admins, events of a user of their own org
                        $email = strtolower(trim($v));
                        $userIds = [];
                        if (strtolower($this->Auth->user('email')) === $email) {
                            $userIds = [$this->Auth->user('id')];
                        } else if ($this->_isAdmin()) {
                            $userIds = $this->Event->User->find('column', [
                                'fields' => ['User.id'],
                                'conditions' => [
                                    'LOWER(User.email)' => $email,
                                    'User.org_id' => $this->Auth->user('org_id'),
                                ],
                            ]);
                        }
                        if (empty($userIds)) {
                            $nothing = true;
                            continue 2;
                        }
                        $this->paginate['conditions']['AND'][] = ['Event.user_id' => $userIds];
                        break;
                    }

                    // if the first character is '!', search for NOT LIKE the rest of the string (excluding the '!' itself of course)
                    $pieces = explode('|', $v);
                    $usersToMatch = array();
                    $positiveQuery = false;
                    foreach ($pieces as $piece) {
                        if ($piece[0] === '!') {
                            $users = $this->Event->User->find('column', array(
                                'fields' => array('User.id'),
                                'conditions' => array('User.email LIKE' => '%' . strtolower(substr($piece, 1)) . '%')
                            ));
                            if (!empty($users)) {
                                $this->paginate['conditions']['AND'][] = array('Event.user_id !=' => $users);
                            }
                        } else {
                            $positiveQuery = true;
                            $users = $this->Event->User->find('column', array(
                                'fields' => array('User.id'),
                                'conditions' => array('User.email LIKE' => '%' . strtolower($piece) . '%')
                            ));
                            $usersToMatch = array_merge($usersToMatch, $users);
                        }
                    }

                    if ($positiveQuery) {
                        if (empty($usersToMatch)) {
                            $nothing = true;
                        } else {
                            $this->paginate['conditions']['AND'][] = ['Event.user_id' => array_unique($usersToMatch, SORT_REGULAR)];
                        }
                    }
                    break;
                case 'distribution':
                case 'analysis':
                case 'threatlevel':
                    if ($v == "") {
                        continue 2;
                    }
                    $filterString = "";
                    $searchTermInternal = $searchTerm;
                    if ($searchTerm === 'threatlevel') {
                        $searchTermInternal = 'threat_level_id';
                        $terms = $this->Event->ThreatLevel->listThreatLevels();
                    } elseif ($searchTerm === 'analysis') {
                        $terms = $this->Event->analysisLevels;
                    } else {
                        $terms = $this->Event->distributionLevels;
                    }
                    $pieces = is_array($v) ? $v : explode('|', $v);
                    $test = array();
                    foreach ($pieces as $piece) {
                        if ($filterString != "") {
                            $filterString .= '|';
                        }
                        if ($piece[0] === '!') {
                            $filterString .= $terms[substr($piece, 1)];
                            $this->paginate['conditions']['AND'][] = array('Event.' . $searchTermInternal . ' !=' => substr($piece, 1));
                        } else {
                            $filterString .= $terms[$piece];
                            $test['OR'][] = array('Event.' . $searchTermInternal => $piece);
                        }
                    }
                    $this->paginate['conditions']['AND'][] = $test;
                    $v = $filterString;
                    break;
                case 'minimal':
                    $tableName = $this->Event->EventReport->table;
                    $eventReportQuery = sprintf('EXISTS (SELECT id FROM %s WHERE %s.event_id = Event.id AND %s.deleted = FALSE)', $tableName, $tableName, $tableName);
                    $this->paginate['conditions']['AND'][] = [
                        'OR' => [
                            ['Event.attribute_count >' => 0],
                            [$eventReportQuery]
                        ]
                    ];
                    break;
                case 'value':
                    if ($v == "") {
                        continue 2;
                    }
                    if (is_scalar($v)) {
                        $v = (string)$v;
                    }
                    $conditions['OR'] = [
                        ['Attribute.value1' => $v],
                        ['Attribute.value2' => $v],
                    ];

                    $eventIds = $this->Event->Attribute->fetchAttributes($this->Auth->user(), array(
                        'conditions' => $conditions,
                        'flatten' => true,
                        'event_ids' => true,
                        'list' => true,
                    ));

                    $this->paginate['conditions']['AND'][] = array('Event.id' => $eventIds);

                    break;
                case 'is_extension':
                    $params = ["is_extension" => $v];
                    $conditions = array();
                    $conditions = $this->Event->set_filter_extending($params, $conditions, null);
                    if (!empty($conditions['AND'])) {
                        foreach ($conditions['AND'] as $cond) {
                            $this->paginate['conditions']['AND'][] = $cond;
                        }
                    }
                    break;
                case 'is_extended':
                    $params = ["is_extended" => $v];
                    $conditions = array();
                    $conditions = $this->Event->set_filter_extended($params, $conditions, null);
                    if (!empty($conditions['AND'])) {
                        foreach ($conditions['AND'] as $cond) {
                            $this->paginate['conditions']['AND'][] = $cond;
                        }
                    }
                    break;
                case 'galaxy':
                    if ($v === '' || $v === [] || !Configure::read('MISP.tagging')) {
                        continue 2;
                    }
                    $galaxyConditions = $this->__galaxyFilterConditions(is_array($v) ? $v : explode('|', $v));
                    if ($galaxyConditions === false) {
                        $nothing = true;
                        break;
                    }
                    foreach ($galaxyConditions as $galaxyCondition) {
                        $this->paginate['conditions']['AND'][] = $galaxyCondition;
                    }
                    break;
                case 'pending':
                    if ($v === '' || !in_array((string)$v, ['0', '1'], true)) {
                        continue 2;
                    }
                    $this->paginate['conditions']['AND'][] = $v == 1
                        ? ['Event.publish_timestamp >' => 0, 'Event.timestamp > Event.publish_timestamp']
                        : ['OR' => ['Event.publish_timestamp' => 0, 'Event.timestamp <= Event.publish_timestamp']];
                    break;
                case 'firstpublished':
                    if ($v == "") {
                        continue 2;
                    }
                    if (is_array($v) && isset($v[0]) && isset($v[1])) {
                        $this->paginate['conditions']['AND'][] = ['Event.first_publication >=' => $this->Event->resolveTimeDelta($v[0])];
                        $this->paginate['conditions']['AND'][] = ['Event.first_publication <=' => $this->Event->resolveTimeDelta($v[1])];
                    } else {
                        $this->paginate['conditions']['AND'][] = ['Event.first_publication >=' => $this->Event->resolveTimeDelta($v)];
                    }
                    break;
                default:
                    continue 2;
            }
            $passedArgsArray[$searchTerm] = $v;
        }
        return $passedArgsArray;
    }

    /**
     * IDs of the events carrying, on the event or on one of its attributes
     * the user can see, a cluster of one of the named galaxies.
     *
     * @param array $galaxyNames
     * @return array
     */
    private function __eventIdsTaggedWithGalaxy(array $galaxyNames)
    {
        $tagIds = $this->Event->EventTag->Tag->find('column', [
            'fields' => ['Tag.id'],
            'joins' => [
                [
                    'table' => 'galaxy_clusters',
                    'alias' => 'GalaxyCluster',
                    'type' => 'INNER',
                    'conditions' => ['GalaxyCluster.tag_name = Tag.name'],
                ],
                [
                    'table' => 'galaxies',
                    'alias' => 'Galaxy',
                    'type' => 'INNER',
                    'conditions' => ['Galaxy.id = GalaxyCluster.galaxy_id'],
                ],
            ],
            'conditions' => ['Galaxy.name' => $galaxyNames],
        ]);
        if (empty($tagIds)) {
            return [];
        }
        $eventIds = $this->Event->EventTag->find('column', [
            'conditions' => ['EventTag.tag_id' => $tagIds],
            'fields' => ['EventTag.event_id'],
        ]);
        $attributeEventIds = $this->Event->visibleAttributeTagEventIds($this->Auth->user(), $tagIds);
        return array_values(array_unique(array_merge($eventIds, $attributeEventIds)));
    }

    public function index()
    {
        return $this->__eventIndex();
    }

    /**
     * The events index, over all the events the user may see or over a part
     * of them: $scope['conditions'] narrows the list, and $scope['proposals']
     * attaches each event's proposals (the Overmind proposal index).
     *
     * @param array $scope
     * @return CakeResponse|null
     */
    private function __eventIndex(array $scope = [])
    {
        // if not admin or own org, check private as well..
        if (!$this->_isSiteAdmin()) {
            $conditions = $this->Event->createEventConditions($this->Auth->user());
            if ($this->userRole['perm_sync'] && $this->Auth->user('Server')['push_rules']) {
                $conditions['AND'][] = $this->Event->filterRulesToConditions($this->Auth->user('Server')['push_rules']);
            }
            $this->paginate = Set::merge($this->paginate, array('conditions' => $conditions));
        }
        if (!empty($scope['conditions'])) {
            $this->paginate['conditions']['AND'][] = $scope['conditions'];
        }
        // list the events
        $urlparams = "";
        $overrideAbleParams = array('all', 'attribute', 'published', 'eventid', 'datefrom', 'dateuntil', 'org', 'eventinfo', 'tag', 'tags', 'distribution', 'sharinggroup', 'analysis', 'threatlevel', 'email', 'hasproposal', 'timestamp', 'publishtimestamp', 'publish_timestamp', 'minimal', 'value', 'is_extension', 'is_extended', 'include_event_tags_fingerprint', 'galaxy', 'pending', 'firstpublished');
        $paginationParams = array('limit', 'page', 'sort', 'direction', 'order');
        $passedArgs = $this->passedArgs;

        if (!empty($this->request->data)) {
            if (isset($this->request->data['request'])) {
                $this->request->data = $this->request->data['request'];
            }
            foreach ($this->request->data as $k => $v) {
                if (str_starts_with($k, 'search') && in_array(strtolower(substr($k, 6)), $overrideAbleParams, true)) {
                    unset($this->request->data[$k]);
                    $this->request->data[strtolower(substr($k, 6))] = $v;
                } else if (in_array(strtolower($k), $overrideAbleParams, true)) {
                    unset($this->request->data[$k]);
                    $this->request->data[strtolower($k)] = $v;
                }
            }
            foreach ($overrideAbleParams as $oap) {
                if (isset($this->request->data[$oap])) {
                    $passedArgs['search' . $oap] = $this->request->data[$oap];
                }
            }
            foreach ($paginationParams as $paginationParam) {
                if (isset($this->request->data[$paginationParam])) {
                    $passedArgs[$paginationParam] = $this->request->data[$paginationParam];
                }
            }
        }

        // check each of the passed arguments whether they're a filter (could also be a sort for example) and if yes, add it to the pagination conditions
        $nothing = false;
        $passedArgsArray = $this->__setIndexFilterConditions($passedArgs, $urlparams, $nothing);
        $this->loadModel('GalaxyCluster');

        // for REST, don't use the pagination. With this, we'll escape the limit of events shown on the index.
        if ($this->_isRest()) {
            if ($nothing) {
                return $this->RestResponse->viewData([], $this->response->type(), false, false, false, ['X-Result-Count' => 0]);
            }
            return $this->__indexRestResponse($passedArgs);
        }

        $this->paginate['contain']['ThreatLevel'] = [
            'fields' => array('ThreatLevel.name')
        ];
        $this->paginate['contain']['EventTag'] = [
            'fields' => ['EventTag.event_id', 'EventTag.tag_id', 'EventTag.local', 'EventTag.relationship_type'],
        ];
        if ($this->_isSiteAdmin()) {
            $this->paginate['contain'][] = 'User.email';
        }

        if ($nothing) {
            $this->paginate['conditions']['AND'][] = ['Event.id' => -1]; // do not fetch any event
        }
        $this->Event->includeAnalystData = isset($passedArgs['includeAnalystData']) ? $passedArgs['includeAnalystData'] : false;
        $this->paginate['includeAnalystData'] = isset($passedArgs['includeAnalystData']) ? $passedArgs['includeAnalystData'] : false;
        $withCards = $this->theme === 'Overmind';
        // ?stats=0: a page embedding the index shows its own figures instead.
        $withStats = $withCards && $this->request->query('stats') !== '0';
        if ($withStats) {
            $this->Event->Behaviors->load('EventIndexStats', [
                'lastLogin' => (int)$this->Auth->user('last_login'),
            ]);
        }
        $events = $this->paginate();
        if ($withStats) {
            $this->set('indexStats', $this->Event->indexStats());
            $this->Event->Behaviors->unload('EventIndexStats');
        }
        // ?strip=date: the Event date strip in the filter bar, its figures in the count line.
        if ($withCards && $this->request->query('strip') === 'date') {
            $stripConditions = $this->paginate['conditions'] ?? [];
            foreach ($this->eventDateFilter['keys'] ?? [] as $key) {
                unset($stripConditions['AND'][$key]);
            }
            $this->set('indexDateStrip', EventDateStrip::build(
                $this->Event,
                $stripConditions,
                $this->eventDateFilter['from'] ?? null,
                $this->eventDateFilter['to'] ?? null,
                date('Y-m-d')
            ));
        }

        if (count($events) === 1 && isset($this->passedArgs['searchall'])) {
            $this->redirect(array('controller' => 'events', 'action' => 'view', $events[0]['Event']['id']));
        }

        list($possibleColumns, $enabledColumns, $savedHiddenColumns) = $this->__indexColumns();
        $attachColumns = $enabledColumns;
        if ($withCards) {
            // The cards ignore the table's hidden columns; the optional counts
            // still follow their MISP.show*OnIndex settings via $possibleColumns.
            $attachColumns = array_unique(array_merge(
                $enabledColumns,
                array_intersect($possibleColumns, ['correlations', 'report_count', 'sightings', 'proposals']),
                ['tags', 'clusters', 'attribute_count']
            ));
        }
        $events = $this->__attachInfoToEvents($attachColumns, $events);
        if (!empty($scope['proposals'])) {
            $events = $this->__attachProposalsToEvents($events);
        }

        $this->__noKeyNotification();
        App::uses('ValueLabelPriority', 'Tools/ValueIntelligence');
        $profile = ClassRegistry::init('AnalystProfile')->resolveFor($this->Auth->user());
        $labelPlan = ValueLabelPriority::planFor($profile);
        $this->set('labelPlan', $labelPlan);
        $this->set('possibleColumns', $possibleColumns);
        $this->set('columns', $enabledColumns);
        $this->set('savedHiddenColumns', $savedHiddenColumns);
        $this->set('eventDescriptions', $this->Event->fieldDescriptions);
        $this->set('analysisLevels', $this->Event->analysisLevels);
        $this->set('distributionLevels', $this->Event->distributionLevels);
        $this->set('shortDist', $this->Event->shortDist);
        $this->set('distributionData', $this->__genDistributionGraph(-1));
        $this->set('urlparams', $urlparams);
        $this->set('passedArgsArray', $passedArgsArray);
        $this->set('passedArgs', JsonTool::encodeForScript($passedArgs));

        $extendedUuids = array_filter(array_map(fn($event) => $event['Event']['extends_uuid'] ?? null, $events));

        $extendedEvents = [];
        if ($extendedUuids) {
            $extendedEvents = array_column($this->Event->fetchSimpleEvents(
                $this->Auth->user(),
                ['conditions' => ['Event.uuid' => $extendedUuids]]
            ), 'Event', 'uuid');
        }
        $this->set('extendedEvents', $extendedEvents);
        if ($withCards) {
            $events = $this->__attachCardsToEvents(
                $events,
                $profile,
                $labelPlan,
                array_column($extendedEvents, null, 'uuid')
            );
        }
        $this->set('events', $events);
        if ($withCards) {
            $this->set('filterLabels', $this->__indexFilterLabels($passedArgs));
            $this->set('orgGrading', ClassRegistry::init('AnalystProfile')->gradingFor($this->Auth->user()));
        }

        if ($this->request->is('ajax')) {
            $this->autoRender = false;
            $this->layout = false;
            $this->render('ajax/index');
        }
    }

    /**
     * @param array $passedArgs
     * @return CakeResponse
     */
    private function __indexRestResponse(array $passedArgs)
    {
        // We do not want to allow instances to pull our data that can't make sense of protected mode events
        $requesterVersion = SyncTool::requesterMispVersion($this->request);
        $skipProtected = $requesterVersion !== null && version_compare($requesterVersion, '2.4.156') < 0;

        $fieldNames = $this->Event->schema();
        $minimal = !empty($passedArgs['searchminimal']) || !empty($passedArgs['minimal']);
        $includeEventTagsFingerprint = !empty($passedArgs['searchinclude_event_tags_fingerprint']) || !empty($passedArgs['include_event_tags_fingerprint']);
        if ($minimal) {
            $contain = ['Orgc.uuid'];
            if ($includeEventTagsFingerprint) {
                $contain[] = 'EventTag';
            }
            $rules = [
                'recursive' => -1,
                'fields' => array('id', 'timestamp', 'sighting_timestamp', 'published', 'uuid'),
                'contain' => $contain,
            ];
        } else {
            // Remove user ID from fetched fields
            unset($fieldNames['user_id']);
            $rules = [
                'contain' => ['EventTag'],
                'fields' => array_keys($fieldNames),
                'includeAnalystData' => isset($passedArgs['includeAnalystData']) ? $passedArgs['includeAnalystData'] : false,
            ];
        }
        if (isset($passedArgs['sort']) && isset($fieldNames[$passedArgs['sort']])) {
            if (isset($passedArgs['direction']) && in_array(strtoupper($passedArgs['direction']), ['ASC', 'DESC'])) {
                $rules['order'] = array('Event.' . $passedArgs['sort'] => $passedArgs['direction']);
            } else {
                $rules['order'] = array('Event.' . $passedArgs['sort'] => 'ASC');
            }
        }
        if (isset($this->paginate['conditions'])) {
            $rules['conditions'] = $this->paginate['conditions'];
        }
        // Protected events this instance cannot sign are excluded in the query
        // itself, so pages stay full and X-Result-Count matches what is served.
        $visible = [['Event.protected' => null], ['Event.protected' => 0]];
        if (!$skipProtected) {
            $signableEventIds = $this->Event->CryptographicKey->eventIdsSignableByInstanceKey();
            if (!empty($signableEventIds)) {
                $visible[] = ['Event.id' => $signableEventIds];
            }
        }
        $rules['conditions']['AND'][] = ['OR' => $visible];
        $paginationRules = array('page', 'limit', 'sort', 'direction');
        foreach ($paginationRules as $paginationRule) {
            if (isset($passedArgs[$paginationRule])) {
                $rules[$paginationRule] = $passedArgs[$paginationRule];
            }
        }
        if (isset($passedArgs['order'])) {
            $validatedOrder = $this->Event->findOrder(
                $passedArgs['order'],
                'Event',
                array_keys($fieldNames)
            );
            if ($validatedOrder !== null) {
                $rules['order'] = $validatedOrder;
            }
        }

        if (empty($rules['limit'])) {
            $events = [];
            $i = 1;
            $rules['limit'] = 20000;
            while (true) {
                $rules['page'] = $i++;
                $temp = $this->Event->find('all', $rules);
                $resultCount = count($temp);
                if ($resultCount !== 0) {
                    array_push($events, ...$temp);
                }
                if ($resultCount < $rules['limit']) {
                    break;
                }
            }
            unset($temp);
            $absoluteTotal = count($events);
        } else {
            $counting_rules = $rules;
            unset($counting_rules['limit']);
            unset($counting_rules['page']);
            $absoluteTotal = $this->Event->find('count', $counting_rules);

            $events = $absoluteTotal === 0 ? [] : $this->Event->find('all', $rules);
        }

        $isCsvResponse = $this->response->type() === 'text/csv';

        // Collect all tag IDs that are events
        if (!$minimal || $includeEventTagsFingerprint) {
            $tagIds = [];
            foreach (array_column($events, 'EventTag') as $eventTags) {
                foreach (array_column($eventTags, 'tag_id') as $tagId) {
                    $tagIds[$tagId] = true;
                }
            }

            if (!empty($tagIds)) {
                $tags = $this->Event->EventTag->Tag->find('all', [
                    'conditions' => [
                        'Tag.id' => array_keys($tagIds),
                        'Tag.exportable' => 1,
                    ],
                    'recursive' => -1,
                    'fields' => ['Tag.id', 'Tag.name', 'Tag.colour', 'Tag.is_galaxy'],
                ]);
                unset($tagIds);
                $tags = array_column(array_column($tags, 'Tag'), null, 'id');

                foreach ($events as $k => $event) {
                    if (empty($event['EventTag'])) {
                        continue;
                    }
                    foreach ($event['EventTag'] as $k2 => $et) {
                        if (!isset($tags[$et['tag_id']])) {
                            unset($events[$k]['EventTag'][$k2]); // tag not exists or is not exportable
                        } else {
                            $events[$k]['EventTag'][$k2]['Tag'] = $tags[$et['tag_id']];
                        }
                    }
                    $events[$k]['EventTag'] = array_values($events[$k]['EventTag']);
                }
                if (!$minimal && !$isCsvResponse) {
                    $events = $this->GalaxyCluster->attachClustersToEventIndex($this->Auth->user(), $events, false);
                }
            }
        }

        if (!$minimal) {
            // Fetch all org and sharing groups that are in events
            $orgIds = [];
            $sharingGroupIds = [];
            foreach ($events as $event) {
                $orgIds[$event['Event']['org_id']] = true;
                $orgIds[$event['Event']['orgc_id']] = true;
                $sharingGroupIds[$event['Event']['sharing_group_id']] = true;
            }
            if (!empty($orgIds)) {
                $orgs = $this->Event->Org->find('all', [
                    'conditions' => ['Org.id' => array_keys($orgIds)],
                    'recursive' => -1,
                    'fields' => $this->paginate['contain']['Org']['fields'],
                ]);
                unset($orgIds);
                $orgs = array_column(array_column($orgs, 'Org'), null, 'id');
            } else {
                $orgs = [];
            }
            unset($sharingGroupIds[0]);
            if (!empty($sharingGroupIds)) {
                $sharingGroups = $this->Event->SharingGroup->find('all', [
                    'conditions' => ['SharingGroup.id' => array_keys($sharingGroupIds)],
                    'recursive' => -1,
                    'fields' => $this->paginate['contain']['SharingGroup']['fields'],
                ]);
                unset($sharingGroupIds);
                $sharingGroups = array_column(array_column($sharingGroups, 'SharingGroup'), null, 'id');
            }
            foreach ($events as $key => $event) {
                $temp = $event['Event'];
                $temp['Org'] = $orgs[$temp['org_id']];
                $temp['Orgc'] = $orgs[$temp['orgc_id']];
                if ($temp['sharing_group_id'] != 0) {
                    $temp['SharingGroup'] = $sharingGroups[$temp['sharing_group_id']];
                }
                $rearrangeObjects = array('GalaxyCluster', 'EventTag');
                foreach ($rearrangeObjects as $ro) {
                    if (isset($event[$ro])) {
                        $temp[$ro] = $event[$ro];
                    }
                }
                $events[$key] = $temp;
            }
            unset($sharingGroups);
            unset($orgs);
            if ($this->response->type() === 'application/xml') {
                $events = array('Event' => $events);
            }
        } else { // minimal
            foreach ($events as $key => $event) {
                $event['Event']['orgc_uuid'] = $event['Orgc']['uuid'];
                if ($includeEventTagsFingerprint) {
                    $event['Event']['event_tags_fingerprint'] = $this->Event->getTagsFingerprint($event['EventTag']);
                }
                $events[$key] = $event['Event'];
            }
        }

        if ($isCsvResponse) {
            App::uses('CsvExport', 'Export');
            $export = new CsvExport();
            $events = $export->eventIndex($events);
        }

        return $this->RestResponse->viewData($events, $this->response->type(), false, false, false, ['X-Result-Count' => $absoluteTotal]);
    }

    private function __indexColumns()
    {
        $possibleColumns = [];

        if ($this->_isSiteAdmin() && !Configure::read('MISP.showorgalternate')) {
            $possibleColumns[] = 'owner_org';
        }

        $possibleColumns[] = 'is_extension';

        if (Configure::read('MISP.tagging')) {
            $possibleColumns[] = 'clusters';
            $possibleColumns[] = 'tags';
            $possibleColumns[] = 'highlights';
        }

        $possibleColumns[] = 'attribute_count';

        if (Configure::read('MISP.showCorrelationsOnIndex')) {
            $possibleColumns[] = 'correlations';
        }

        // Overmind marks the events holding reports, as it does analyst graphs
        if (Configure::read('MISP.showEventReportCountOnIndex') || $this->theme === 'Overmind') {
            $possibleColumns[] = 'report_count';
        }

        if (Configure::read('MISP.showSightingsCountOnIndex')) {
            $possibleColumns[] = 'sightings';
        }

        if (Configure::read('MISP.showProposalsCountOnIndex')) {
            $possibleColumns[] = 'proposals';
        }

        if ($this->_isSiteAdmin()) {
            $possibleColumns[] = 'creator_user';
        }
 
        $possibleColumns[] = 'timestamp';
        $possibleColumns[] = 'publish_timestamp';

        $userDisabledColumns = $this->User->UserSetting->getValueForUser($this->Auth->user()['id'], 'event_index_hide_columns');
        $saved = $userDisabledColumns !== null;
        if ($saved) {
            $userDisabledColumns = array_intersect(
                (array)$userDisabledColumns,
                UserSetting::EVENT_INDEX_HIDEABLE_COLUMNS
            );
        } else {
            $userDisabledColumns = $this->theme === 'Overmind'
                ? self::OVERMIND_HIDDEN_INDEX_COLUMNS
                : self::DEFAULT_HIDDEN_INDEX_COLUMNS;
        }

        $enabledColumns = array_diff($possibleColumns, $userDisabledColumns);

        return [$possibleColumns, $enabledColumns, $saved ? array_values($userDisabledColumns) : null];
    }

    private function __attachInfoToEvents(array $columns, array $events)
    {
        if (empty($events)) {
            return [];
        }

        $user = $this->Auth->user();

        if (in_array('tags', $columns, true) || in_array('clusters', $columns, true) || in_array('highlights', $columns, true)) {
            $events = $this->Event->attachTagsToEvents($events);
            $events = $this->GalaxyCluster->attachClustersToEventIndex($user, $events, true);
            $events = $this->__attachHighlightedTagsToEvents($events);
        }

        if (in_array('attribute_count', $columns, true)) {
            $events = $this->Event->attachObjectCountToEvents(
                $events,
                Event::INDEX_OBJECT_LIMIT
            );
            // Overmind's attribute count links to the tab that lists them.
            if ($this->theme === 'Overmind') {
                $events = $this->Event->attachAttributesInObjectsOnlyToEvents($events);
            }
        }

        if (in_array('correlations', $columns, true)) {
            // Overmind's column links straight to the Correlation tab, so it has
            // to count what that tab lists: correlations on an excluded or
            // over-correlating value are dropped there. The legacy theme and the
            // API keep the unfiltered count.
            $events = $this->Event->attachCorrelationCountToEvents(
                $user,
                $events,
                $this->theme === 'Overmind'
            );
        }

        if (in_array('sightings', $columns, true)) {
            $events = $this->Event->attachSightingsCountToEvents($user, $events);
        }

        if (in_array('proposals', $columns, true)) {
            $events = $this->Event->attachProposalsCountToEvents($user, $events);
        }

        if (in_array('report_count', $columns, true)) {
            $events = $this->Event->EventReport->attachReportCountsToEvents($user, $events);
        }

        return $events;
    }

    /**
     * Each event's open proposals: how many, the last one's time, and the
     * organisations that made them, most proposals first. One query for the
     * page, one for the organisations.
     *
     * @param array $events
     * @return array with Event.Proposals: count, last, orgs (id, name, uuid, count)
     */
    private function __attachProposalsToEvents(array $events)
    {
        $eventIds = array_map('intval', Hash::extract($events, '{n}.Event.id'));
        if (empty($eventIds)) {
            return $events;
        }
        $this->loadModel('ShadowAttribute');
        $rows = $this->ShadowAttribute->find('all', [
            'fields' => [
                'ShadowAttribute.event_id', 'ShadowAttribute.org_id',
                'COUNT(*) AS n', 'MAX(ShadowAttribute.timestamp) AS last',
            ],
            'conditions' => ['ShadowAttribute.event_id' => $eventIds, 'ShadowAttribute.deleted' => 0],
            'group' => ['ShadowAttribute.event_id', 'ShadowAttribute.org_id'],
            'recursive' => -1,
            'callbacks' => false,
        ]);
        $orgs = $this->Event->Orgc->find('all', [
            'conditions' => ['Orgc.id' => array_unique(Hash::extract($rows, '{n}.ShadowAttribute.org_id'))],
            'fields' => ['Orgc.id', 'Orgc.name', 'Orgc.uuid'],
            'recursive' => -1,
        ]);
        $orgs = Hash::combine($orgs, '{n}.Orgc.id', '{n}.Orgc');
        $byEvent = [];
        foreach ($rows as $row) {
            $eventId = (int)$row['ShadowAttribute']['event_id'];
            $orgId = (int)$row['ShadowAttribute']['org_id'];
            $n = (int)$row[0]['n'];
            $entry = $byEvent[$eventId] ?? ['count' => 0, 'last' => 0, 'orgs' => []];
            $entry['count'] += $n;
            $entry['last'] = max($entry['last'], (int)$row[0]['last']);
            $entry['orgs'][] = ($orgs[$orgId] ?? ['id' => $orgId, 'name' => (string)$orgId, 'uuid' => null]) + ['count' => $n];
            $byEvent[$eventId] = $entry;
        }
        foreach ($events as &$event) {
            $entry = $byEvent[(int)$event['Event']['id']] ?? ['count' => 0, 'last' => 0, 'orgs' => []];
            usort($entry['orgs'], function ($a, $b) {
                return $b['count'] <=> $a['count'];
            });
            $event['Event']['Proposals'] = $entry;
            $event['Event']['proposals_count'] = $entry['count'];
        }
        unset($event);
        return $events;
    }

    /**
     * What the Overmind index card draws, as EventCard on each event. A fixed
     * number of queries for the page, whatever its size.
     *
     * @param array $events with tags, clusters and counts attached
     * @param array|null $profile the viewer's analyst profile
     * @param array $plan ValueLabelPriority::planFor($profile)
     * @param array $extendedEvents uuid => Event the viewer may see
     * @return array
     */
    private function __attachCardsToEvents(array $events, $profile, array $plan, array $extendedEvents)
    {
        if (empty($events)) {
            return $events;
        }
        App::uses('EventCardBatch', 'Tools/EventOverview');
        $user = $this->Auth->user();
        $cards = EventCardBatch::cards($events, $user, $profile, $plan);
        $uuids = array_column(array_column($events, 'Event'), 'uuid');

        // Callbacks off: AnalystData::afterFind resolves orgs and child notes per row.
        $Graph = ClassRegistry::init('Graph');
        $graphRows = $Graph->find('all', [
            'conditions' => ['AND' => [
                ['Graph.object_type' => 'Event', 'Graph.object_uuid' => $uuids],
                $Graph->buildConditions($user),
            ]],
            'fields' => ['Graph.uuid', 'Graph.name', 'Graph.object_uuid', 'Graph.revision'],
            'order' => ['Graph.modified' => 'DESC'],
            'recursive' => -1,
            'callbacks' => false,
        ]);
        $graphs = [];
        foreach ($graphRows as $row) {
            $graphs[$row['Graph']['object_uuid']][] = [
                'uuid' => $row['Graph']['uuid'],
                'name' => $row['Graph']['name'],
                'revision' => (int)$row['Graph']['revision'],
            ];
        }

        $extendedBy = [];
        $rows = $this->Event->find('all', [
            'conditions' => ['AND' => [
                ['Event.extends_uuid' => $uuids],
                $this->Event->createEventConditions($user),
            ]],
            'fields' => ['Event.extends_uuid', 'COUNT(*) AS children'],
            'group' => ['Event.extends_uuid'],
            'recursive' => -1,
        ]);
        foreach ($rows as $row) {
            $extendedBy[$row['Event']['extends_uuid']] = (int)$row[0]['children'];
        }

        foreach ($events as $k => $event) {
            $e = $event['Event'];
            $extends = null;
            if (!empty($e['extends_uuid'])) {
                $parent = $extendedEvents[$e['extends_uuid']] ?? null;
                $extends = $parent
                    ? ['id' => (int)$parent['id'], 'info' => $parent['info'], 'uuid' => $e['extends_uuid']]
                    : ['id' => null, 'info' => null, 'uuid' => $e['extends_uuid']];
            }
            $events[$k]['EventCard'] = $cards[$k] + [
                'graphs' => $graphs[$e['uuid']] ?? [],
                'extends' => $extends,
                'extended_by' => $extendedBy[$e['uuid']] ?? 0,
            ];
        }
        return $events;
    }

    private function __noKeyNotification()
    {
        $onlyEncrypted = Configure::read('GnuPG.onlyencrypted');
        $bodyOnlyEncrypted = Configure::read('GnuPG.bodyonlyencrypted');
        if (!$onlyEncrypted && !$bodyOnlyEncrypted) {
            return;
        }

        $user = $this->Event->User->fillKeysToUser($this->Auth->user());
        if (!empty($user['gpgkey'])) {
            return; // use has PGP key
        }

        if ($onlyEncrypted) {
            if (Configure::read('SMIME.enabled') && empty($user['certif_public'])) {
                $this->Flash->info(__('No X.509 certificate or PGP key set in your profile. To receive emails, submit your public certificate or PGP key in your profile.'));
            } elseif (!Configure::read('SMIME.enabled')) {
                $this->Flash->info(__('No PGP key set in your profile. To receive emails, submit your public key in your profile.'));
            }
        } elseif ($bodyOnlyEncrypted && $user['autoalert']) {
            if (Configure::read('SMIME.enabled') && empty($user['certif_public'])) {
                $this->Flash->info(__('No X.509 certificate or PGP key set in your profile. To receive attributes in emails, submit your public certificate or PGP key in your profile.'));
            } elseif (!Configure::read('SMIME.enabled')) {
                $this->Flash->info(__('No PGP key set in your profile. To receive attributes in emails, submit your public key in your profile.'));
            }
        }
    }

    public function filterEventIndex()
    {
        $passedArgsArray = array();
        $filtering = array(
            'published' => 2,
            'org' => array('OR' => array(), 'NOT' => array()),
            'tag' => array('OR' => array(), 'NOT' => array()),
            'eventid' => array('OR' => array(), 'NOT' => array()),
            'date' => array('from' => "", 'until' => ""),
            'eventinfo' => array('OR' => array(), 'NOT' => array()),
            'all' => array('OR' => array(), 'NOT' => array()),
            'threatlevel' => array('OR' => array(), 'NOT' => array()),
            'distribution' => array('OR' => array(), 'NOT' => array()),
            'sharinggroup' => array('OR' => array(), 'NOT' => array()),
            'analysis' => array('OR' => array(), 'NOT' => array()),
            'attribute' => array('OR' => array(), 'NOT' => array()),
            'hasproposal' => 2,
            'is_extension' => 2,
            'is_extended' => 2,
            'timestamp' => array('from' => "", 'until' => ""),
            'publishtimestamp' => array('from' => "", 'until' => "")
        );

        if ($this->_isSiteAdmin()) {
            $filtering['email'] = array('OR' => array(), 'NOT' => array());
        }

        foreach ($this->passedArgs as $k => $v) {
            if (str_starts_with($k, 'search')) {
                $searchTerm = substr($k, 6);
                switch ($searchTerm) {
                    case 'published':
                    case 'is_extension':
                    case 'is_extended':
                    case 'hasproposal':
                        $filtering[$searchTerm] = $v;
                        break;
                    case 'Datefrom':
                        $filtering['date']['from'] = $v;
                        break;
                    case 'Dateuntil':
                        $filtering['date']['until'] = $v;
                        break;
                    case 'email':
                    case 'org':
                    case 'eventid':
                    case 'tag':
                    case 'eventinfo':
                    case 'attribute':
                    case 'threatlevel':
                    case 'distribution':
                    case 'sharinggroup':
                    case 'analysis':
                        if ($v == "" || ($searchTerm == 'email' && !$this->_isSiteAdmin())) {
                            continue 2;
                        }
                        $pieces = explode('|', $v);
                        foreach ($pieces as $piece) {
                            if ($piece[0] == '!') {
                                $filtering[$searchTerm]['NOT'][] = substr($piece, 1);
                            } else {
                                $filtering[$searchTerm]['OR'][] = $piece;
                            }
                        }
                        break;
                }
                $passedArgsArray[$searchTerm] = $v;
            }
        }
        $this->set('filtering', json_encode($filtering));

        $tagNames = $this->Event->EventTag->Tag->find('list', [
            'fields' => ['Tag.id', 'Tag.name'],
        ]);
        $tagJSON = [];
        foreach ($tagNames as $tagId => $tagName) {
            $tagJSON[] = array('id' => $tagId, 'value' => $tagName);
        }

        $rules = [
            'published' => __('Published'),
            'eventid' => __('Event ID'),
            'tag' => __('Tag'),
            'date' => __('Date'),
            'eventinfo' => __('Event info'),
            'threatlevel' => __('Threat level'),
            'distribution' => __('Distribution'),
            'sharinggroup' => __('Sharing group'),
            'analysis' => __('Analysis'),
            'is_extension' => __('Is extension'),
            'is_extended'  => __('Is extended'),
            'attribute' => __('Attribute'),
            'hasproposal' => __('Has proposal'),
            'timestamp' => __('Last change at'),
            'publishtimestamp' => __('Published at'),
            'all' => __('Search in all fields'),
        ];

        if ($this->_isSiteAdmin()) {
            $rules['email'] = __('Email');
        }
        if (Configure::read('MISP.showorg')) {
            $orgs = $this->Event->Orgc->find('list', array(
                'fields' => array('Orgc.id', 'Orgc.name'),
                'sort' => array('lower(Orgc.name) asc')
            ));
            $this->set('showorg', true);
            $this->set('orgs', $orgs);
            $rules['org'] = __('Organisation');
        } else {
            $this->set('showorg', false);
        }
        $sharingGroups = $this->Event->SharingGroup->fetchAllAuthorised($this->Auth->user(), 'name', true);
        $this->set('sharingGroups', $sharingGroups);
        $this->set('tags', $tagNames);
        $this->set('tagJSON', JsonTool::encodeForScript($tagJSON));
        $this->set('rules', $rules);
        $this->layout = false;
    }

    public function viewEventAttributes($id, $all = false)
    {
        $filterData = array(
            'paramArray' => self::ACCEPTED_FILTERING_NAMED_PARAMS,
            'named_params' => $this->request->params['named']
        );
        $filters = $this->_harvestParameters($filterData, $exception);
        if ($exception) {
            return $exception;
        }

        // Remove default filters
        foreach ($filters as $filterName => $filterValue) {
            if (isset(self::DEFAULT_FILTERING_RULE[$filterName]) && self::DEFAULT_FILTERING_RULE[$filterName] == $filterValue) {
                unset($filters[$filterName]);
            }
        }

        $this->Event->Attribute->includeAnalystData = true;
        $this->Event->Attribute->includeAnalystDataRecursive = true;

        if (isset($filters['focus'])) {
            $this->set('focus', $filters['focus']);
        }
        $conditions = [
            'eventid' => $id,
            'includeFeedCorrelations' => true,
            'includeWarninglistHits' => true,
            'fetchFullClusters' => false,
            'includeAllTags' => true,
            'includeGranularCorrelations' => true,
            'includeEventCorrelations' => true, // event correlations are need for filtering
            'noEventReports' => true, // event reports for view are loaded dynamically
            'noSightings' => true,
            'includeServerCorrelations' => $filters['includeServerCorrelations'] ?? 1,
        ];
        if (isset($filters['extended'])) {
            $conditions['extended'] = 1;
            $this->set('extended', 1);
        } else {
            $this->set('extended', 0);
        }
        if (!empty($filters['extending'])) {
            $conditions['extending'] = 1;
            $this->set('extending', 1);
        } else {
            $this->set('extending', 0);
        }
        if (!empty($filters['overrideLimit'])) {
            $conditions['overrideLimit'] = 1;
        }
        if (isset($filters['deleted'])) {
            if ($filters['deleted'] == 1) { // both
                $conditions['deleted'] = [0, 1];
            } elseif ($filters['deleted'] == 0) { // not-deleted only (default)
                $conditions['deleted'] = 0;
            } else { // only deleted
                $conditions['deleted'] = 1;
            }
        }
        if (isset($filters['toIDS']) && $filters['toIDS'] != 0) {
            $conditions['to_ids'] = $filters['toIDS'] == 2 ? 0 : 1;
        }
        if (!empty($filters['includeRelatedTags'])) {
            $this->set('includeRelatedTags', 1);
            $conditions['includeRelatedTags'] = 1;
        } else {
            $this->set('includeRelatedTags', 0);
        }
        if (!empty($filters['includeDecayScore'])) {
            $this->set('includeDecayScore', 1);
            $conditions['includeDecayScore'] = 1;
        } else {
            $this->set('includeDecayScore', 0);
        }

        // Site admin can view event as different user
        if ($this->_isSiteAdmin() && isset($this->request->params['named']['viewAs'])) {
            $user = $this->User->getAuthUser($this->request->params['named']['viewAs']);
            if (empty($user)) {
                throw new NotFoundException(__("User not found"));
            }
        } else {
            $user = $this->Auth->user();
        }

        $results = $this->Event->fetchEvent($user, $conditions);
        if (empty($results)) {
            throw new NotFoundException(__('Invalid event'));
        }
        $event = $results[0];

        $emptyEvent = empty($event['Object']) && empty($event['Attribute']);
        $this->set('emptyEvent', $emptyEvent);

        $attributeTagsName = $this->Event->Attribute->AttributeTag->extractAttributeTagsNameFromEvent($event);
        $this->set('attributeTags', array_values($attributeTagsName['tags']));
        $this->set('attributeClusters', array_values($attributeTagsName['clusters']));

        if (isset($filters['distribution'])) {
            if (!is_array($filters['distribution'])) {
                $filters['distribution'] = array($filters['distribution']);
            }
            $temp = implode('|', $filters['distribution']);
            $this->__applyQueryString($event, $temp, 'distribution');
        }
        if (isset($filters['searchFor']) && $filters['searchFor'] !== '') {
            if (isset($filters['filterColumnsOverwrite'])) {
                $this->__applyQueryString($event, $filters['searchFor'], $filters['filterColumnsOverwrite']);
            } else {
                $this->__applyQueryString($event, $filters['searchFor']);
            }
            $this->set('passedArgsArray', array('all' => $filters['searchFor']));
        }
        if (isset($filters['attributeType']) && $filters['attributeType'] !== '') {
            $this->__applyQueryString($event, $filters['attributeType'], 'type');
        }
        if (isset($filters['taggedAttributes']) && $filters['taggedAttributes'] !== '') {
            $this->__applyQueryString($event, $filters['taggedAttributes'], 'Tag.name');
        }
        if (isset($filters['galaxyAttachedAttributes']) && $filters['galaxyAttachedAttributes'] !== '') {
            $this->__applyQueryString($event, $filters['galaxyAttachedAttributes'], 'Tag.name');
        }

        // remove galaxies tags
        $containsProposals = !empty($event['ShadowAttribute']);;
        $this->loadModel('Taxonomy');
        foreach ($event['Object'] as $k => $object) {
            if (isset($object['Attribute'])) {
                foreach ($object['Attribute'] as $k2 => $attribute) {
                    if (!empty($attribute['AttributeTag'])) {
                        $this->Event->Attribute->removeGalaxyClusterTags($event['Object'][$k]['Attribute'][$k2]);

                        $tagConflicts = $this->Taxonomy->checkIfTagInconsistencies($attribute['AttributeTag']);
                        $event['Object'][$k]['Attribute'][$k2]['tagConflicts'] = $tagConflicts;
                    }
                    if (!$containsProposals && !empty($attribute['ShadowAttribute'])) {
                        $containsProposals = true;
                    }
                }
            }
        }

        foreach ($event['Attribute'] as &$attribute) {
            if (!empty($attribute['AttributeTag'])) {
                $this->Event->Attribute->removeGalaxyClusterTags($attribute);

                $tagConflicts = $this->Taxonomy->checkIfTagInconsistencies($attribute['AttributeTag']);
                $attribute['tagConflicts'] = $tagConflicts;
            }
            if (!$containsProposals && !empty($attribute['ShadowAttribute'])) {
                $containsProposals = true;
            }
        }
        if (empty($this->passedArgs['sort'])) {
            $filters['sort'] = 'timestamp';
            $filters['direction'] = 'desc';
        }
        $sightingsData = $this->Event->Sighting->eventsStatistic([$event], $user);
        $this->set('sightingsData', $sightingsData);
        $params = $this->Event->rearrangeEventForView($event, $filters, $all, $sightingsData);
        if (!empty($filters['includeSightingdb']) && Configure::read('Plugin.Sightings_sighting_db_enable')) {
            $this->loadModel('Sightingdb');
            $event = $this->Sightingdb->attachToEvent($event, $this->Auth->user());
        }
        $this->params->params['paging'] = array($this->modelClass => $params);
        $this->set('event', $event);
        $this->set('includeOrgColumn', (isset($conditions['extended']) || isset($conditions['extending']) || $containsProposals));
        $this->set('includeSightingdb', (!empty($filters['includeSightingdb']) && Configure::read('Plugin.Sightings_sighting_db_enable')));
        $this->set('deleted', isset($filters['deleted']) && $filters['deleted'] != 0);
        $this->set('attributeFilter', isset($filters['attributeFilter']) ? $filters['attributeFilter'] : 'all');
        $this->set('filters', $filters);
        $advancedFiltering = $this->__checkIfAdvancedFiltering($filters);
        $this->set('advancedFilteringActive', $advancedFiltering['active'] ? 1 : 0);
        $this->set('advancedFilteringActiveRules', $advancedFiltering['activeRules']);
        $this->set('mayModify', $this->__canModifyEvent($event, $user));
        $this->set('mayPublish', $this->__canPublishEvent($event, $user));
        $this->response->disableCache();

        // Remove `focus` attribute from URI
        $uriArray = explode('/', $this->request->here);
        foreach ($uriArray as $k => $v) {
            if (strpos($v, 'focus:') === 0) {
                unset($uriArray[$k]);
            }
            $this->request->here = implode('/', $uriArray);
        }

        if (!empty($filters['includeSightingdb']) && Configure::read('Plugin.Sightings_sighting_db_enable')) {
            $this->set('sightingdbs', $this->Sightingdb->getSightingdbList($user));
        }
        $this->set('currentUri', $this->request->here);
        $this->layout = false;
        $this->__eventViewCommon($user);
        $this->render('/Elements/eventattribute');
    }

    /**
     * @param array $user
     * @param array $event
     * @param bool $continue
     * @param int $fromEvent
     */
    private function __viewUI(array $user, $event, $continue, $fromEvent)
    {
        $this->loadModel('Taxonomy');
        $filterData = array(
            'request' => $this->request,
            'paramArray' => self::ACCEPTED_FILTERING_NAMED_PARAMS,
            'named_params' => $this->request->params['named']
        );
        $exception = false;
        $warningTagConflicts = array();
        $filters = $this->_harvestParameters($filterData, $exception);
        $analystData = $this->Event->attachAnalystData($event['Event']);
        $event['Event'] = array_merge($event['Event'], $analystData);
        $emptyEvent = (empty($event['Object']) && empty($event['Attribute']));
        $this->set('emptyEvent', $emptyEvent);

        // set the data for the contributors / history field
        $contributors = $this->Event->ShadowAttribute->getEventContributors($event['Event']['id']);
        $this->set('contributors', $contributors);

        // set the pivot data
        $this->helpers[] = 'Pivot';
        if ($continue) {
            $this->__continuePivoting($event['Event']['id'], $event['Event']['info'], $event['Event']['date'], $fromEvent);
        } else {
            $this->__startPivoting($event['Event']['id'], $event['Event']['info'], $event['Event']['date']);
        }
        $pivot = $this->Session->read('pivot_thread');
        $this->__arrangePivotVertical($pivot);
        $this->__setDeletable($pivot, $event['Event']['id'], true);
        $this->set('allPivots', $this->Session->read('pivot_thread'));
        $this->set('pivot', $pivot);

        // workaround to get number of correlation per related event
        $relatedEventCorrelationCount = array();
        if (!empty($event['RelatedAttribute'])) {
            foreach ($event['RelatedAttribute'] as $relatedAttribute) {
                foreach ($relatedAttribute as $relation) {
                    $relatedEventCorrelationCount[$relation['id']][$relation['value']] = true;
                }
            }
        }
        foreach ($relatedEventCorrelationCount as $key => $relation) {
            $relatedEventCorrelationCount[$key] = count($relation);
        }

        $this->Event->removeGalaxyClusterTags($event);

        $tagConflicts = $this->Taxonomy->checkIfTagInconsistencies($event['EventTag']);
        foreach ($tagConflicts['global'] as $tagConflict) {
            $warningTagConflicts[$tagConflict['taxonomy']['Taxonomy']['namespace']] = $tagConflict['taxonomy'];
        }
        foreach ($tagConflicts['local'] as $tagConflict) {
            $warningTagConflicts[$tagConflict['taxonomy']['Taxonomy']['namespace']] = $tagConflict['taxonomy'];
        }
        $this->set('tagConflicts', $tagConflicts);

        $attributeCount = isset($event['Attribute']) ? count($event['Attribute']) : 0;
        $objectCount = isset($event['Object']) ? count($event['Object']) : 0;
        $oldestTimestamp = PHP_INT_MAX;
        $containsProposals = !empty($event['ShadowAttribute']);
        $modDate = date("Y-m-d", $event['Event']['timestamp']);
        $modificationMap = array($modDate => 1);
        foreach ($event['Attribute'] as $k => $attribute) {
            if ($oldestTimestamp > $attribute['timestamp']) {
                $oldestTimestamp = $attribute['timestamp'];
            }
            $modDate = date("Y-m-d", $attribute['timestamp']);
            $modificationMap[$modDate] = !isset($modificationMap[$modDate]) ? 1 : $modificationMap[$modDate] + 1;

            $this->Event->Attribute->removeGalaxyClusterTags($event['Attribute'][$k]);

            if (!empty($attribute['AttributeTag'])) {
                $tagConflicts = $this->Taxonomy->checkIfTagInconsistencies($attribute['AttributeTag']);
                foreach ($tagConflicts['global'] as $tagConflict) {
                    $warningTagConflicts[$tagConflict['taxonomy']['Taxonomy']['namespace']] = $tagConflict['taxonomy'];
                }
                foreach ($tagConflicts['local'] as $tagConflict) {
                    $warningTagConflicts[$tagConflict['taxonomy']['Taxonomy']['namespace']] = $tagConflict['taxonomy'];
                }
                $event['Attribute'][$k]['tagConflicts'] = $tagConflicts;
            }
            if (!$containsProposals && !empty($attribute['ShadowAttribute'])) {
                $containsProposals = true;
            }
        }
        foreach ($event['Object'] as $k => $object) {
            $modDate = date("Y-m-d", $object['timestamp']);
            $modificationMap[$modDate] = !isset($modificationMap[$modDate])? 1 : $modificationMap[$modDate] + 1;
            if (!empty($object['Attribute'])) {
                $attributeCount += count($object['Attribute']);
                foreach ($object['Attribute'] as $k2 => $attribute) {
                    if ($oldestTimestamp > $attribute['timestamp']) {
                        $oldestTimestamp = $attribute['timestamp'];
                    }

                    $modDate = date("Y-m-d", $attribute['timestamp']);
                    $modificationMap[$modDate] = !isset($modificationMap[$modDate])? 1 : $modificationMap[$modDate] + 1;

                    $this->Event->Attribute->removeGalaxyClusterTags($event['Object'][$k]['Attribute'][$k2]);

                    if (!empty($attribute['AttributeTag'])) {
                        $tagConflicts = $this->Taxonomy->checkIfTagInconsistencies($attribute['AttributeTag']);
                        foreach ($tagConflicts['global'] as $tagConflict) {
                            $warningTagConflicts[$tagConflict['taxonomy']['Taxonomy']['namespace']] = $tagConflict['taxonomy'];
                        }
                        foreach ($tagConflicts['local'] as $tagConflict) {
                            $warningTagConflicts[$tagConflict['taxonomy']['Taxonomy']['namespace']] = $tagConflict['taxonomy'];
                        }
                        $event['Object'][$k]['Attribute'][$k2]['tagConflicts'] = $tagConflicts;
                    }
                    if (!$containsProposals && !empty($attribute['ShadowAttribute'])) {
                        $containsProposals = true;
                    }
                }
            }
        }
        if ($containsProposals && $this->__canPublishEvent($event, $user)) {
            $mess = $this->Session->read('Message');
            if (empty($mess)) {
                $this->Flash->info(__('This event has active proposals for you to accept or discard.'));
            }
        }

        $attributeTagsName = $this->Event->Attribute->AttributeTag->extractAttributeTagsNameFromEvent($event);
        $this->set('attributeTags', array_values($attributeTagsName['tags']));
        $this->set('attributeClusters', array_values($attributeTagsName['clusters']));

        $this->set('warningTagConflicts', $warningTagConflicts);
        $filters['sort'] = 'timestamp';
        $filters['direction'] = 'desc';
        if (isset($filters['distribution'])) {
            if (!is_array($filters['distribution'])) {
                $filters['distribution'] = array($filters['distribution']);
            }
            $temp = implode('|', $filters['distribution']);
            $this->__applyQueryString($event, $temp, 'distribution');
        }
        $modificationMapCSV = 'Date,Close\n';
        $startDate = array_keys($modificationMap);
        sort($startDate);
        $startDate = $startDate[0];
        $this->set('startDate', $startDate);
        $today = strtotime(date('Y-m-d'));
        if (($today - 172800) > $startDate) {
            $startDate = date('Y-m-d', $today - 172800);
        }
        for ($date = $startDate; strtotime($date) <= $today; $date = date('Y-m-d', strtotime("+1 day", strtotime($date)))) {
            if (isset($modificationMap[$date])) {
                $modificationMapCSV .= $date . ',' . $modificationMap[$date] . '\n';
            } else {
                $modificationMapCSV .= $date . ',0\n';
            }
        }
        unset($modificationMap);
        $this->loadModel('Sighting');
        $sightingsData = $this->Sighting->eventsStatistic([$event], $user);
        $this->set('sightingsData', $sightingsData);
        $params = $this->Event->rearrangeEventForView($event, $filters, false, $sightingsData);
        if (!empty($filters['includeSightingdb']) && Configure::read('Plugin.Sightings_sighting_db_enable')) {
            $this->loadModel('Sightingdb');
            $event = $this->Sightingdb->attachToEvent($event, $user);
        }
        $this->params->params['paging'] = array($this->modelClass => $params);
        $this->set('event', $event);
        $extensionParams = array(
            'conditions' => array(
                'Event.extends_uuid' => $event['Event']['uuid']
            )
        );
        $extensions = $this->Event->fetchSimpleEvents($user, $extensionParams);
        $this->set('extensions', $extensions);
        if (!empty($event['Event']['extends_uuid'])) {
            $extendedEvent = $this->Event->fetchSimpleEvents($user, array('conditions' => array('Event.uuid' => $event['Event']['extends_uuid'])));
            if (empty($extendedEvent)) {
                $extendedEvent = $event['Event']['extends_uuid'];
            }
            $this->set('extendedEvent', $extendedEvent);
        }
        if (Configure::read('MISP.delegation')) {
            $this->loadModel('EventDelegation');
            $delegationConditions = array('EventDelegation.event_id' => $event['Event']['id']);
            if (empty($user['Role']['perm_site_admin'])) {
                $delegationConditions['OR'] = array('EventDelegation.org_id' => $user['org_id'],
                                                    'EventDelegation.requester_org_id' => $user['org_id']);
            }
            $this->set('delegationRequest', $this->EventDelegation->find('first', array(
                'conditions' => $delegationConditions,
                'recursive' => -1,
                'contain' => array('Org', 'RequesterOrg')
            )));
        }

        $attributeUri = $this->baseurl . '/events/viewEventAttributes/' . $event['Event']['id'];
        foreach ($this->params->named as $k => $v) {
            if (!is_numeric($k)) {
                if (is_array($v)) {
                    foreach ($v as $value) {
                        $attributeUri .= sprintf('/%s[]:%s', $k, $value);
                    }
                } else {
                    $attributeUri .= sprintf('/%s:%s', $k, $v);
                }
            }
        }

        if (!empty($filters['includeSightingdb']) && Configure::read('Plugin.Sightings_sighting_db_enable')) {
            $this->set('sightingdbs', $this->Sightingdb->getSightingdbList($user));
        }
        $this->set('includeOrgColumn', $this->viewVars['extended'] || $this->viewVars['extending'] || $containsProposals);
        $this->set('includeSightingdb', !empty($filters['includeSightingdb']) && Configure::read('Plugin.Sightings_sighting_db_enable'));
        $this->set('relatedEventCorrelationCount', $relatedEventCorrelationCount);
        $this->set('oldest_timestamp', $oldestTimestamp === PHP_INT_MAX ? false : $oldestTimestamp);
        $this->set('missingTaxonomies', $this->Event->missingTaxonomies($event));
        $this->set('currentUri', $attributeUri);
        $this->set('filters', $filters);
        $advancedFiltering = $this->__checkIfAdvancedFiltering($filters);
        $this->set('advancedFilteringActive', $advancedFiltering['active'] ? 1 : 0);
        $this->set('advancedFilteringActiveRules', $advancedFiltering['activeRules']);
        $this->set('modificationMapCSV', $modificationMapCSV);
        $this->set('title_for_layout', __('Event #%s', $event['Event']['id']));
        $this->set('attribute_count', $attributeCount);
        $this->set('object_count', $objectCount);
        $this->set('warnings', $this->Event->generateWarnings($event));
        $this->set('menuData', array('menuList' => 'event', 'menuItem' => 'viewEvent'));
        $this->set('mayModify', $this->__canModifyEvent($event, $user));
        $this->set('mayPublish', $this->__canPublishEvent($event, $user));
        $this->set('eventReportSummary', $this->Event->EventReport->getSummaryForEvent($user, $event['Event']['id']));
        try {
            $instanceKey = $event['Event']['protected'] ? $this->Event->CryptographicKey->ingestInstanceKey() : null;
        } catch (Exception $e) {
            $instanceKey = null;
        }
        $this->set('instanceFingerprint', $instanceKey);
        $this->__eventViewCommon($user);
    }

    private function __eventViewCommon(array $user)
    {
        $this->set('defaultFilteringRules', self::DEFAULT_FILTERING_RULE);
        $this->set('typeGroups', array_keys(MispAttribute::TYPE_GROUPINGS));

        /*
         * Which labels this reader's analyst profile asks to see first.
         *
         * **Here and not in `__viewUI`**, because the attribute rows —
         * where the tag and galaxy columns actually are — are rendered
         * by `viewEventAttributes`, which is its own action and never
         * runs `__viewUI`. This method is what all three event-view
         * paths share, so setting it once here is what reaches the
         * fragment as well as the page.
         *
         * A view variable rather than an element parameter:
         * `View::_renderElement` merges the view variables into every
         * element's scope, so `ajaxTags` and `galaxyQuickViewNew` —
         * several elements deep, behind `eventattribute` and
         * `row_attribute` — read it without the elements between them
         * carrying something they have no use for.
         *
         * One statement. `resolveFor()` memoises per request, and both
         * elements treat an absent or empty plan as *render what you
         * were handed*, so an instance whose profile declares no
         * priority draws exactly what it draws today.
         * prd/personas/04-label-surfaces.md §6, D52.
         */
        App::uses('ValueLabelPriority', 'Tools/ValueIntelligence');
        $this->set('labelPlan', ValueLabelPriority::planFor(
            ClassRegistry::init('AnalystProfile')->resolveFor($user)
        ));

        $orgTable = $this->Event->Orgc->find('list', array(
            'fields' => array('Orgc.id', 'Orgc.name')
        ));
        $this->set('orgTable', $orgTable);

        $dataForView = array(
            'Attribute' => array('attrDescriptions' => 'fieldDescriptions', 'distributionDescriptions' => 'distributionDescriptions', 'distributionLevels' => 'distributionLevels', 'shortDist' => 'shortDist'),
            'Event' => array('eventDescriptions' => 'fieldDescriptions', 'analysisDescriptions' => 'analysisDescriptions', 'analysisLevels' => 'analysisLevels')
        );
        foreach ($dataForView as $m => $variables) {
            if ($m === 'Event') {
                $currentModel = $this->Event;
            } elseif ($m === 'Attribute') {
                $currentModel = $this->Event->Attribute;
            }
            foreach ($variables as $alias => $variable) {
                $this->set($alias, $currentModel->{$variable});
            }
        }

        if (Configure::read('Plugin.Enrichment_services_enable')) {
            $this->loadModel('Module');
            $modules = $this->Module->getEnabledModules($user);
            $this->set('modules', $modules);
        }
        if (Configure::read('Plugin.Cortex_services_enable')) {
            $this->loadModel('Module');
            $cortex_modules = $this->Module->getEnabledModules($user, false, 'Cortex');
            $this->set('cortex_modules', $cortex_modules);
        }
        $this->set('sightingsDbEnabled', (bool)Configure::read('Plugin.Sightings_sighting_db_enable'));
    }

    /**
     * Routes an event view to the API payload (view1), the theme's own event
     * page (view2) or the legacy page (viewLegacy), keeping this URL.
     *
     * @param int|string $id Event ID or UUID
     * @param bool $continue legacy pivot thread: continue it
     * @param int|null $fromEvent legacy pivot thread: event pivoted from
     */
    public function view($id = null, $continue = false, $fromEvent = null)
    {
        $target = $this->__viewTarget();
        if ($target === 'view') {
            $exists = $this->Event->fetchSimpleEvent(
                $this->Auth->user(), $id, ['fields' => ['id']]
            );
            return new CakeResponse(['status' => $exists ? 200 : 404]);
        }
        $this->view = $target;
        if ($target === 'view2') {
            // The view2 chrome (breadcrumb, `here`, BS5) keys off the action
            $this->request->params['action'] = $target;
        }
        if ($target === 'viewLegacy') {
            return $this->viewLegacy($id, $continue, $fromEvent);
        }
        return $this->{$target}($id);
    }

    /**
     * The action view() dispatches the current request to, or 'view' itself
     * for a HEAD existence check.
     *
     * @return string
     */
    private function __viewTarget()
    {
        if ($this->request->is('head')) {
            return 'view';
        }
        if ($this->_isRest()) {
            return 'view1';
        }
        if (MispTheme::carriesView($this->theme, 'Events', 'view2')) {
            return 'view2';
        }
        return 'viewLegacy';
    }

    /**
     * The event as served to API clients.
     *
     * @param int|string $id Event ID or UUID
     */
    public function view1($id = null)
    {
        if ($this->__viewTarget() !== 'view1') {
            return $this->view($id);
        }
        $namedParams = $this->request->params['named'];
        $conditions = $this->__viewEventConditions($id, true);
        $conditions['includeAnalystData'] = true;
        $conditions['includeAttachments'] =
            $namedParams['includeAttachments'] ?? true;
        $passThrough = [
            'includeEventCorrelations',
            'includeFeedCorrelations',
            'includeWarninglistHits',
            'noEventReports',
            'noShadowAttributes',
        ];
        foreach ($passThrough as $param) {
            if (isset($namedParams[$param])) {
                $conditions[$param] = $namedParams[$param];
            }
        }
        $user = $this->__viewAsUser(false);
        $event = $this->__fetchViewEvent($user, $conditions);
        if ($event['Event']['protected']) {
            $this->RestResponse->signContents = true;
            // Signed along: a receiver that knows it then refuses this body
            // without its exact-byte signature
            $event['Event']['signature_version'] = 2;
        }
        return $this->__restResponse($event);
    }

    /**
     * The event page of themes that do not ship their own (Events/view2.ctp).
     *
     * @param int|string $id Event ID or UUID
     * @param bool $continue continue the pivot thread
     * @param int|null $fromEvent event pivoted from
     */
    public function viewLegacy(
        $id = null,
        $continue = false,
        $fromEvent = null
    ) {
        if ($this->__viewTarget() !== 'viewLegacy') {
            return $this->view($id, $continue, $fromEvent);
        }
        $namedParams = $this->request->params['named'];
        $conditions = $this->__viewEventConditions($id, false);
        $conditions['includeAllTags'] = true;
        // event reports for view are loaded dynamically
        $conditions['noEventReports'] = true;
        $conditions['noSightings'] = true;
        $conditions['fetchFullClusters'] = false;
        if (!empty($namedParams['overrideLimit'])) {
            $conditions['overrideLimit'] = 1;
        }
        $user = $this->__viewAsUser(true);
        $event = $this->__fetchViewEvent($user, $conditions);

        $this->set('extended', empty($conditions['extended']) ? 0 : 1);
        $this->set('extending', empty($conditions['extending']) ? 0 : 1);
        $this->set('deleted', $this->__viewDeletedParam() > 0);
        $this->set(
            'includeRelatedTags',
            empty($namedParams['includeRelatedTags']) ? 0 : 1
        );
        $this->set(
            'includeDecayScore',
            empty($namedParams['includeDecayScore']) ? 0 : 1
        );

        $this->__setHighlightedTags($event);

        if (
            $this->_isSiteAdmin() &&
            $event['Event']['orgc_id'] !== $this->Auth->user('org_id')
        ) {
            $this->Flash->info(__('You are currently logged in as a site administrator and about to edit an event not belonging to your organisation. This goes against the sharing model of MISP. Use a normal user account for day to day work.'));
        }
        $this->__viewUI($user, $event, $continue, $fromEvent);
    }

    /**
     * @return mixed the `deleted` filter as passed, named parameter or body
     */
    private function __viewDeletedParam()
    {
        $deleted = 0;
        if (isset($this->request->params['named']['deleted'])) {
            $deleted = $this->request->params['named']['deleted'];
        }
        if (isset($this->request->data['deleted'])) {
            $deleted = $this->request->data['deleted'];
        }
        return $deleted;
    }

    /**
     * fetchEvent() conditions shared by view1 and viewLegacy; $isRest picks
     * the defaults that differ between the two.
     *
     * @param int|string $id Event ID or UUID
     * @param bool $isRest
     * @return array
     */
    private function __viewEventConditions($id, $isRest)
    {
        if (is_numeric($id)) {
            $conditions = array('eventid' => $id);
        } else if (Validation::uuid($id)) {
            $conditions = array('event_uuid' => $id);
        } else {
            throw new NotFoundException(__('Invalid event'));
        }

        $namedParams = $this->request->params['named'];
        $data = $this->request->data;
        $deleted = $this->__viewDeletedParam();
        // old instances pull deleted and non-deleted data in one go
        $legacySyncPull = $this->userRole['perm_sync'] && $isRest &&
            !$this->userRole['perm_site_admin'];
        if ($legacySyncPull && $deleted == 1) {
            $conditions['deleted'] = array(0, 1);
        } else {
            if (is_array($deleted)) {
                $conditions['deleted'] = $deleted;
            } else if ($deleted == 1) { // both
                $conditions['deleted'] = [0, 1];
            } elseif ($deleted == 0) { // not-deleted only
                $conditions['deleted'] = 0;
            } else { // only deleted
                $conditions['deleted'] = 1;
            }
        }
        if (isset($namedParams['toIDS']) && $namedParams['toIDS'] != 0) {
            $conditions['to_ids'] = $namedParams['toIDS'] == 2 ? 0 : 1;
        }
        if (!empty($namedParams['includeRelatedTags'])) {
            $conditions['includeRelatedTags'] = 1;
        }
        if (!empty($namedParams['includeDecayScore'])) {
            $conditions['includeDecayScore'] = 1;
        }
        if (!empty($namedParams['public'])) {
            $conditions['distribution'] = array(3, 5);
        }
        if (!empty($namedParams['excludeGalaxy'])) {
            $conditions['excludeGalaxy'] = 1;
            if (!empty($namedParams['includeCustomGalaxyCluster'])) {
                $conditions['includeCustomGalaxyCluster'] = 1;
            }
        }
        if (!empty($namedParams['noSightings'])) {
            $conditions['noSightings'] = 1;
        }
        if (!empty($namedParams['extended']) || !empty($data['extended'])) {
            $conditions['extended'] = 1;
        }
        if (!empty($namedParams['extending']) || !empty($data['extending'])) {
            $conditions['extending'] = 1;
        }
        $conditions['excludeLocalTags'] = false;
        $conditions['includeWarninglistHits'] = true;
        if (isset($namedParams['excludeLocalTags'])) {
            $conditions['excludeLocalTags'] = $namedParams['excludeLocalTags'];
        }
        $conditions['includeFeedCorrelations'] = 1;
        if (!$isRest || !empty($namedParams['includeGranularCorrelations'])) {
            $conditions['includeGranularCorrelations'] = 1;
        }
        $conditions['includeServerCorrelations'] =
            $namedParams['includeServerCorrelations'] ?? ($isRest ? 0 : 1);
        return $conditions;
    }

    /**
     * Site admins may view an event as another user (viewAs named parameter).
     *
     * @param bool $notify flash which user the event is viewed as
     * @return array
     */
    private function __viewAsUser($notify)
    {
        $namedParams = $this->request->params['named'];
        if (!$this->_isSiteAdmin() || !isset($namedParams['viewAs'])) {
            return $this->Auth->user();
        }
        $user = $this->User->getAuthUser($namedParams['viewAs']);
        if (empty($user)) {
            throw new NotFoundException(__("User not found"));
        }
        if ($notify) {
            $this->Flash->info(__(
                'Viewing event as %s from %s',
                h($user['email']),
                h($user['Organisation']['name'])
            ));
        }
        return $user;
    }

    /**
     * @param array $user
     * @param array $conditions
     * @return array the event, narrowed by the searchFor-style named
     *               parameters
     */
    private function __fetchViewEvent(array $user, array $conditions)
    {
        $namedParams = $this->request->params['named'];
        $results = $this->Event->fetchEvent($user, $conditions);
        if (empty($results)) {
            throw new NotFoundException(__('Invalid event'));
        }
        $event = $results[0];
        // Attach related attributes to proper attribute
        if (
            !empty($namedParams['includeGranularCorrelations']) &&
            !empty($event['RelatedAttribute'])
        ) {
            foreach ($event['RelatedAttribute'] as $attributeId => $relation) {
                foreach ($event['Attribute'] as $k2 => $attribute) {
                    if ((int)$attribute['id'] == $attributeId) {
                        $event['Attribute'][$k2]['RelatedAttribute'][] =
                            $relation;
                        break 2;
                    }
                }
                foreach ($event['Object'] as $k2 => $object) {
                    foreach ($object['Attribute'] as $k3 => $attribute) {
                        if ((int)$attribute['id'] == $attributeId) {
                            $event['Object'][$k2]['Attribute'][$k3]
                                ['RelatedAttribute'][] = $relation;
                            break 3;
                        }
                    }
                }
            }
        }

        $this->Event->id = $event['Event']['id'];
        $queryStrings = [
            'searchFor' => false,
            'taggedAttributes' => 'Tag.name',
            'galaxyAttachedAttributes' => 'Tag.name',
        ];
        foreach ($queryStrings as $param => $columns) {
            if (isset($namedParams[$param]) && $namedParams[$param] !== '') {
                $this->__applyQueryString(
                    $event, $namedParams[$param], $columns
                );
            }
        }
        return $event;
    }

    /**
     * Lightweight event view endpoint that only loads the
     * event shell (metadata, org, tags, galaxies). Attributes
     * and objects are NOT loaded — they are fetched via
     * dedicated paginated endpoints. API clients get that shell as JSON.
     *
     * @param int|string $id Event ID or UUID
     */
    public function view2($id = null)
    {
        $target = $this->__viewTarget();
        if ($target !== 'view2' && $target !== 'view1') {
            return $this->view($id);
        }
        $isRest = $target === 'view1';
        $user = $this->__viewAsUser(!$isRest);

        // Fetch event metadata only — no attributes, no objects
        $event = $this->Event->fetchSimpleEvent($user, $id, [
            'contain' => [
                'Org',
                'Orgc',
                'ThreatLevel',
                'SharingGroup' => ['Organisation'],
                'User' => ['fields' => ['User.email']],
            ],
        ]);
        if (empty($event)) {
            throw new NotFoundException(__('Invalid event'));
        }

        $event = $this->__enrichEvent($event, $user);

        if ($isRest) {
            return $this->RestResponse->viewData(
                $event,
                $this->response->type()
            );
        }

        // Extended / extending view: the tabs below span several events, so
        // resolve the set first and count over all of it.
        $extensionSet = $this->__extensionViewContext($user, $event);
        if (count($extensionSet['ids']) > 1) {
            $event = $this->__overviewReports($event, $user, $extensionSet['ids']);
        }
        // A deep link onto one attribute opens the tab listing it
        $focus = $this->request->params['named']['focus'] ?? null;
        $focusTab = null;
        if (is_string($focus) && Validation::uuid($focus)) {
            $focused = $this->Event->Attribute->fetchAttributesSimple($user, [
                'conditions' => [
                    'Attribute.uuid' => $focus,
                    'Attribute.event_id' => $extensionSet['ids'],
                    'Attribute.deleted' => 0,
                ],
                'fields' => ['Attribute.object_id'],
            ]);
            if (!empty($focused)) {
                $focusTab = empty($focused[0]['Attribute']['object_id']) ? 'attributes' : 'objects';
            }
        }
        $this->set('focusTab', $focusTab);

        $countShells = [];
        foreach ($extensionSet['events'] as $extensionEvent) {
            $countShells[] = ['Event' => [
                'id' => $extensionEvent['id'],
                'org_id' => $extensionEvent['org_id'],
            ]];
        }

        $withCounts = $this->Event->attachObjectAndAttributeCountToEvents($countShells);
        $objectCount = array_sum(array_column(
            array_column($withCounts, 'Event'), 'object_count'
        ));
        $this->set('object_count', $objectCount);
        $overviewTool = new EventOverviewTool();
        $this->set('has_object_references', ($objectCount > 0 && $overviewTool->hasReferences($extensionSet['ids']))
            || $overviewTool->hasRelationships($user, $extensionSet['ids']));
        //non-object attributes only (object_id = 0)
        $this->set('attribute_count', array_sum(array_column(
            array_column($withCounts, 'Event'), 'attribute_count_no_objects'
        )));

        $this->loadModel('EventReport');
        $withReportCount = $this->EventReport->attachReportCountsToEvents($user, $countShells);
        $reportCount = array_sum(array_column(
            array_column($withReportCount, 'Event'), 'report_count'
        ));
        $this->set('report_count', $reportCount);
        if ($reportCount > 0) {
            $this->loadModel('EventReportTemplateVariable');
            $this->set('reportTemplateVariables', $this->EventReportTemplateVariable->getAll());
        }

        $sgids = $this->Event->SharingGroup->authorizedIds($user);
        // The tab is filled by correlations/eventCorrelations, which goes
        // through getAttributesRelatedToEvent() - count the same set or the tab
        // header promises rows the tab does not have.
        $this->set('correlation_count', $this->Event->getRelatedEventCount($user, $event['Event']['id'], $sgids, true));

        $this->set('event', $event);
        $this->set('contributors', $this->Event->ShadowAttribute->getEventContributors($event['Event']['id'], true));

        // The checks only ask whether the event has content, so counts stand in for the rows.
        $eventWarnings = [];
        if ($this->__canModifyEvent($event, $user)) {
            $warningEvent = $event;
            $warningEvent['Attribute'] = $this->viewVars['attribute_count'] ? [[]] : [];
            $warningEvent['objects'] = $objectCount ? [[]] : [];
            $eventWarnings = $this->Event->generateWarnings($warningEvent);
        }
        $this->set('eventWarnings', $eventWarnings);

        $this->loadModel('AnalystProfile');
        $this->set('orgGrading', $this->AnalystProfile->gradingFor($user));
        $this->set('overviewMarkings', $this->__overviewMarkings(
            $user,
            count($extensionSet['ids']) > 1
                ? $this->__extensionSetEventTags($extensionSet['ids'])
                : $event['EventTag'],
            $this->__flattenClusters($event)
        ));
        $sharingGroupOrgCount = null;
        if ((int)$event['Event']['distribution'] === 4 && !empty($event['Event']['sharing_group_id'])) {
            $sharingGroupOrgCount = $this->Event->SharingGroup->SharingGroupOrg->find('count', [
                'conditions' => ['SharingGroupOrg.sharing_group_id' => $event['Event']['sharing_group_id']],
                'recursive' => -1,
            ]);
        }
        $this->set('sharingGroupOrgCount', $sharingGroupOrgCount);
        $this->set('distributionOutliers', $this->Event->distributionOutliers($user, $event));

        $this->set('analysisLevels',
            $this->Event->analysisLevels
        );
        $this->set('eventDescriptions',
            $this->Event->fieldDescriptions
        );
        $this->set('distributionLevels',
            $this->Event->distributionLevels
        );
        $this->set('shortDist',
            $this->Event->shortDist
        );
        // Allows the quick action card to determine whether you can offer a delegation or accept/decline a requested one
        if (Configure::read('MISP.delegation')) {
            $this->loadModel('EventDelegation');
            $delegationConditions = ['EventDelegation.event_id' => $event['Event']['id']];
            if (empty($user['Role']['perm_site_admin'])) {
                $delegationConditions['OR'] = [
                    'EventDelegation.org_id' => $user['org_id'],
                    'EventDelegation.requester_org_id' => $user['org_id'],
                ];
            }
            $this->set('delegationRequest', $this->EventDelegation->find('first', [
                'conditions' => $delegationConditions,
                'recursive' => -1,
                'contain' => ['Org', 'RequesterOrg'],
            ]));
        }

        $this->set('menuData', [
            'menuList' => 'event',
            'menuItem' => 'viewEvent',
        ]);
    }

    /**
     * Read the extended / extending named params, resolve the events they pull
     * into the view and publish everything a template needs to tell one origin
     * from another.
     *
     * `extended:1` merges the events extending the one being viewed,
     * `extendedIds:<id>,<id>` only those of them listed, `extending:1` merges
     * the event it extends; both may be on at once. The modes are carried
     * between the event view and its ajax tabs through $extensionSuffix, so a
     * tab reload never silently drops back to the atomic view.
     *
     * View vars set:
     *   extended         int    1 when extending events are merged in
     *   extending        int    1 when the extended event is merged in
     *   extensionView    bool   true when either mode is on
     *   extensionEvents  array  [id => id/uuid/info/Orgc/role/palette plus
     *                            mayModify / mayModifyTag, which differ per
     *                            event: a merged event is not necessarily
     *                            yours to edit]
     *   extensionSuffix  string named-param suffix carrying the mode over
     *
     * @param array $user
     * @param array $event event carrying Event.id, Event.uuid and
     *                     Event.extends_uuid
     * @return array see Event::getExtensionEventSet()
     */
    private function __extensionViewContext(array $user, array $event)
    {
        $namedParams = $this->request->params['named'];
        $data = $this->request->data;
        $extended = (
            !empty($namedParams['extended']) || !empty($data['extended'])
        ) ? 1 : 0;
        $extending = (
            !empty($namedParams['extending']) || !empty($data['extending'])
        ) ? 1 : 0;
        $extendedIds = $namedParams['extendedIds'] ?? $data['extendedIds'] ?? '';
        $extendedIds = array_values(array_unique(array_filter(array_map(
            'intval',
            is_array($extendedIds) ? $extendedIds : explode(',', (string)$extendedIds)
        ))));
        if (!empty($extendedIds)) {
            $extended = $extendedIds;
        }

        $set = $this->Event->getExtensionEventSet(
            $user, $event, $extended, $extending
        );
        $palettes = ExtensionEventColour::assign(
            $event['Event']['id'], $set['ids']
        );
        foreach ($set['events'] as $extensionEventId => $meta) {
            $set['events'][$extensionEventId]['palette'] =
                $palettes[$extensionEventId];
            $shell = ['Event' => [
                'id' => $meta['id'],
                'org_id' => $meta['org_id'],
                'orgc_id' => $meta['orgc_id'],
                'user_id' => $meta['user_id'],
            ]];
            $set['events'][$extensionEventId]['mayModify'] =
                $this->ACL->canModifyEvent($user, $shell);
            $set['events'][$extensionEventId]['mayModifyTag'] =
                $this->ACL->canModifyTag($user, $shell);
        }

        $this->set('extended', empty($extended) ? 0 : 1);
        $this->set('extending', $extending);
        $this->set('extensionView', (bool)($extended || $extending));
        $this->set('extensionEvents', $set['events']);
        $this->set(
            'extensionSuffix',
            (is_array($extended)
                ? '/extendedIds:' . implode(',', $extended)
                : ($extended ? '/extended:1' : ''))
                . ($extending ? '/extending:1' : '')
        );

        return $set;
    }

    /**
     * The marking taxonomies the reader's analyst profile declares, split
     * into those the event carries and those it lacks.
     *
     * @param array $user
     * @param array $eventTags EventTag rows, each with its Tag
     * @param array $clusters the event's clusters, as __flattenClusters() gives them
     * @return array ['declared' => [], 'present' => [], 'absent' => []]
     */
    private function __overviewMarkings(array $user, array $eventTags, array $clusters = [])
    {
        $this->loadModel('AnalystProfile');
        $profile = $this->AnalystProfile->resolveFor($user);
        $pivotLabels = $this->AnalystProfile->pivotLabels(
            $user, ValueLabelPriority::planFor($profile)
        );
        $context = EventContextTool::rows(
            $eventTags, $clusters, null, [], [], $profile,
            $pivotLabels['permitted']
        );
        return [
            'declared' => ValueLabelPriority::markings($profile),
            'present' => $context['markings'],
            'absent' => $context['markings_absent'],
        ];
    }

    /**
     * Event tags of a whole extension set, the viewed event's own first and
     * one row per tag: a tag carried by both the viewed event and one of its
     * relatives stays the viewed event's, so only tags that are genuinely
     * only on a relative are marked as foreign.
     *
     * @param array $eventIds every event in the view, the viewed event first
     * @return array EventTag rows, each carrying its Tag and its event_id
     */
    private function __extensionSetEventTags(array $eventIds)
    {
        $rows = $this->Event->EventTag->find('all', [
            'conditions' => ['EventTag.event_id' => $eventIds],
            'recursive' => -1,
        ]);

        $rowsByEvent = [];
        $tagIds = [];
        foreach ($rows as $row) {
            $eventTag = $row['EventTag'];
            $rowsByEvent[$eventTag['event_id']][] = $eventTag;
            $tagIds[$eventTag['tag_id']] = true;
        }

        $tagsById = [];
        if (!empty($tagIds)) {
            $tags = $this->Event->EventTag->Tag->find('all', [
                'recursive' => -1,
                'conditions' => ['Tag.id' => array_keys($tagIds)],
            ]);
            foreach ($tags as $tag) {
                $tagsById[$tag['Tag']['id']] = $tag['Tag'];
            }
        }

        $merged = [];
        $seen = [];
        foreach ($eventIds as $eventId) {
            foreach ($rowsByEvent[$eventId] ?? [] as $eventTag) {
                $tagId = $eventTag['tag_id'];
                if (isset($seen[$tagId]) || !isset($tagsById[$tagId])) {
                    continue;
                }
                $seen[$tagId] = true;
                $eventTag['Tag'] = $tagsById[$tagId];
                $merged[] = $eventTag;
            }
        }
        return $merged;
    }

    /**
     * Enrich an event shell with tags, galaxies,
     * extension info, and analyst data.
     *
     * @param array $event Event with 'Event' key
     * @param array $user
     * @return array Enriched event
     */
    /**
     * Attach the event's tags (EventTag with Tag) and the galaxy clusters
     * its galaxy tags resolve to (Galaxy, each with GalaxyCluster).
     *
     * @param array $event
     * @param array $user
     * @param array|null $eventIds an extension set, the viewed event first,
     *        whose labels are merged in
     * @return array
     */
    private function __eventLabels(
        array $event,
        array $user,
        $eventIds = null
    ) {
        if (!empty($eventIds)) {
            $event['EventTag'] = $this->__extensionSetEventTags($eventIds);
        } else {
            $event['EventTag'] = $this->__ownEventTags($event);
        }
        return $this->__eventClusters($event, $user);
    }

    private function __ownEventTags(array $event)
    {
        $eventTags = $this->Event->EventTag->find(
            'all',
            [
                'conditions' => [
                    'EventTag.event_id' =>
                        $event['Event']['id'],
                ],
                'recursive' => -1,
            ]
        );
        $tagIds = [];
        foreach ($eventTags as $et) {
            $tagIds[$et['EventTag']['tag_id']] = true;
        }
        $tagsById = [];
        if (!empty($tagIds)) {
            $tags = $this->Event->EventTag->Tag->find(
                'all',
                [
                    'recursive' => -1,
                    'conditions' => [
                        'Tag.id' => array_keys($tagIds),
                    ],
                ]
            );
            foreach ($tags as $tag) {
                $tagsById[$tag['Tag']['id']] =
                    $tag['Tag'];
            }
        }
        $rows = [];
        foreach ($eventTags as $et) {
            $row = $et['EventTag'];
            $tag = $tagsById[$row['tag_id']] ?? null;
            if ($tag) {
                $row['Tag'] = $tag;
                $rows[] = $row;
            }
        }
        return $rows;
    }

    /**
     * The galaxy clusters the event's galaxy tags resolve to, as
     * $event['Galaxy'] (each with its GalaxyCluster list).
     */
    private function __eventClusters(array $event, array $user)
    {
        $galaxyTagNames = [];
        foreach ($event['EventTag'] as $et) {
            if (!empty($et['Tag']['is_galaxy'])) {
                $galaxyTagNames[$et['Tag']['id']] =
                    $et['Tag']['name'];
            }
        }
        $event['Galaxy'] = [];
        if (!empty($galaxyTagNames)) {
            $this->loadModel('GalaxyCluster');
            $clusters = $this->GalaxyCluster
                ->getClustersByTags(
                    $galaxyTagNames, $user,
                    true, false
                );
            if (!empty($clusters)) {
                $clustersByTagId = array_column(
                    array_column(
                        $clusters, 'GalaxyCluster'
                    ),
                    null, 'tag_id'
                );
                foreach ($event['EventTag'] as $et) {
                    if (
                        empty($et['Tag']['is_galaxy'])
                    ) {
                        continue;
                    }
                    $tagId = $et['Tag']['id'];
                    if (
                        !isset($clustersByTagId[$tagId])
                    ) {
                        continue;
                    }
                    $cluster =
                        $clustersByTagId[$tagId];
                    $galaxyId =
                        $cluster['Galaxy']['id'];
                    $cluster['event_tag_id'] =
                        $et['id'];
                    $cluster['event_id'] =
                        $et['event_id'] ?? null;
                    $cluster['local'] =
                        $et['local'] ?? false;
                    $cluster['relationship_type'] =
                        !empty(
                            $et['relationship_type']
                        )
                        ? $et['relationship_type']
                        : false;
                    if (
                        isset(
                            $event['Galaxy'][$galaxyId]
                        )
                    ) {
                        unset($cluster['Galaxy']);
                        $event['Galaxy'][$galaxyId]
                            ['GalaxyCluster'][] =
                                $cluster;
                    } else {
                        $event['Galaxy'][$galaxyId] =
                            $cluster['Galaxy'];
                        unset($cluster['Galaxy']);
                        $event['Galaxy'][$galaxyId]
                            ['GalaxyCluster'] =
                                [$cluster];
                    }
                }
                $event['Galaxy'] = array_values(
                    $event['Galaxy']
                );
            }
        }

        return $event;
    }

    /**
     * The overview's lead report, the most recently modified one, and up to
     * nine others its picker offers, across the given events. A report carries
     * its own distribution, so seeing the event does not mean seeing every
     * report on it: apply the report ACL, as the reports tab does, and skip
     * soft-deleted ones.
     */
    private function __overviewReports(array $event, array $user, array $eventIds)
    {
        $reportConditions =
            $this->Event->EventReport->buildACLConditions($user);
        $reportConditions['AND'][] = [
            'EventReport.event_id' => count($eventIds) === 1 ? $eventIds[0] : $eventIds,
            'EventReport.deleted' => 0,
        ];
        $result = $this->Event->EventReport->find(
            'first',
            [
                'conditions' => $reportConditions,
                'contain' => EventReport::DEFAULT_CONTAIN,
                'order' => ['EventReport.timestamp' => 'DESC', 'EventReport.id' => 'DESC'],
                'recursive' => -1,
            ]
        );
        $event['EventReport'] = $result['EventReport'] ?? null;
        $event['OtherEventReports'] = [];
        if (!empty($event['EventReport'])) {
            $reportConditions['AND'][] = [
                'EventReport.id !=' => $event['EventReport']['id'],
            ];
            $others = $this->Event->EventReport->find('all', [
                'conditions' => $reportConditions,
                'fields' => [
                    'EventReport.id', 'EventReport.uuid', 'EventReport.name',
                    'EventReport.timestamp', 'EventReport.distribution',
                    'EventReport.event_id',
                ],
                'contain' => ['Event' => ['fields' => ['Event.id', 'Event.org_id']]],
                'order' => ['EventReport.timestamp' => 'DESC', 'EventReport.id' => 'DESC'],
                'limit' => 9,
                'recursive' => -1,
            ]);
            $event['OtherEventReports'] = array_column($others, 'EventReport');
        }
        return $event;
    }

    private function __enrichEvent(
        array $event,
        array $user
    ) {
        $event = $this->__eventLabels($event, $user);

        $event = $this->__overviewReports($event, $user, [$event['Event']['id']]);

        // Extension info: events extending this one
        $extensions = $this->Event->fetchSimpleEvents(
            $user,
            [
                'conditions' => [
                    'Event.extends_uuid' =>
                        $event['Event']['uuid'],
                ],
            ],
            true
        );
        $event['Event']['ExtendedBy'] = [];
        foreach ($extensions as $ext) {
            $event['Event']['ExtendedBy'][] = [
                'id' => $ext['Event']['id'],
                'uuid' => $ext['Event']['uuid'],
                'info' => $ext['Event']['info'],
                'Orgc' => $ext['Orgc'] ?? [],
            ];
        }

        // Extension info: event this one extends
        if (!empty($event['Event']['extends_uuid'])) {
            $parent = $this->Event->fetchSimpleEvents(
                $user,
                [
                    'conditions' => [
                        'Event.uuid' =>
                            $event['Event'][
                                'extends_uuid'
                            ],
                    ],
                ],
                true
            );
            if (!empty($parent)) {
                $p = $parent[0];
                $event['Event']['Extends'] = [
                    'id' => $p['Event']['id'],
                    'uuid' => $p['Event']['uuid'],
                    'info' => $p['Event']['info'],
                    'Orgc' => $p['Orgc'] ?? [],
                ];
            } else {
                $event['Event']['Extends'] =
                    $event['Event']['extends_uuid'];
            }
        }

        // Analyst data (notes, opinions, relationships)
        $analystData = $this->Event->attachAnalystData(
            $event['Event']
        );
        $event = array_merge($event, $analystData);

        return $event;
    }

    /**
     * Paginated standalone attributes (object_id=0) for a
     * given event. Returns JSON with DB-level sorting and
     * pagination — no in-memory rearrangement needed.
     *
     * Supports filters via named params or POST data:
     *   page, limit, sort, direction, deleted, category,
     *   type, toIDS, searchFor
     *
     * @param int|string $id Event ID or UUID
     */
    public function viewAttributes($id = null)
    {
        $user = $this->Auth->user();

        $event = $this->Event->fetchSimpleEvent(
            $user,
            $id,
            [
                'fields' => [
                    'Event.id', 'Event.orgc_id',
                    'Event.org_id', 'Event.uuid',
                    'Event.info', 'Event.extends_uuid',
                    'Event.user_id',
                    'Event.publish_timestamp',
                    'Event.distribution',
                    'Event.sharing_group_id',
                    'Event.disable_correlation',
                ],
            ]
        );
        if (empty($event)) {
            throw new NotFoundException(__('Invalid event'));
        }
        $eventId = $event['Event']['id'];

        $namedParams = $this->request->params['named'];
        $data = $this->request->data;

        $options = [];
        $paramKeys = [
            'page', 'limit', 'sort', 'direction',
            'deleted', 'category', 'type', 'toIDS',
            'searchFor', 'flatten', 'proposal',
            'warninglist', 'correlation', 'feed', 'warning', 'analystData', 'narrower', 'seen',
            'tags', 'galaxy', 'org', 'distribution', 'focus',
        ];
        foreach ($paramKeys as $key) {
            if (isset($namedParams[$key])) {
                $options[$key] = $namedParams[$key];
            } elseif (isset($data[$key])) {
                $options[$key] = $data[$key];
            }
        }
        $options = $this->__splitTypeFilter($options);

        $extensionSet = $this->__extensionViewContext($user, $event);
        $options['eventIds'] = $extensionSet['ids'];

        $result = $this->Event->fetchPaginatedAttributes(
            $user,
            $eventId,
            $options
        );

        if ($this->_isRest()) {
            return $this->RestResponse->viewData(
                $result,
                'json'
            );
        }

        $this->__eventViewCommon($user);

        $mayModify = $this->__canModifyEvent(
            $event, $user
        );
        $this->set('mayModify', $mayModify);
        $this->set(
            'mayChangeCorrelation',
            $this->ACL->canDisableCorrelation(
                $user, $event
            )
        );
        $this->set('includeOrgColumn', false);
        $this->set('includeSightingdb', false);
        $this->set('includeDecayScore', false);
        $this->set('includeRelatedTags', false);
        $this->set(
            'disable_multi_select',
            false
        );

        $this->set('attributes', $result['Attribute']);
        $page      = $result['page'];
        $limit     = $result['limit'];
        $total     = $result['total'];
        $pageCount = (int) ceil($total / $limit);
        $current   = count($result['Attribute']);

        // To enable pagination the same way as in AttributesController - index()
        $this->request->params['paging']['MispAttribute'] = [
            'page'      => $page,
            'current'   => $current,
            'count'     => $total,
            'prevPage'  => $page > 1,
            'nextPage'  => $page < $pageCount,
            'pageCount' => $pageCount,
            'order'     => null,
            'limit'     => $limit,
            'options'   => [],
            'paramType' => 'named',
        ];

        $this->set('attributes',         $result['Attribute']);
        $this->set('total',              $total);
        $this->set('page',               $page);
        $this->set('limit',              $limit);
        $this->set('event',              $event);
        $this->set('deleted',            false);
        $this->set('proposal',           !empty($options['proposal']));
        $this->set('flatten',            !empty($options['flatten']));
        $this->set('searchFor',          $options['searchFor'] ?? '');
        $focusId = null;
        if (!empty($options['focus'])) {
            foreach ($result['Attribute'] as $attribute) {
                if ($attribute['uuid'] === $options['focus']) {
                    $focusId = (int)$attribute['id'];
                    break;
                }
            }
        }
        $this->set('focusId', $focusId);

        // Warninglist filter (set from the event view's Warning Lists card):
        $warninglistFilter = null;
        if (!empty($options['warninglist'])) {
            $this->loadModel('Warninglist');
            $warninglist = $this->Warninglist->find('first', [
                'conditions' => [
                    'Warninglist.id' => (int)$options['warninglist'],
                ],
                'fields' => ['Warninglist.id', 'Warninglist.name'],
                'recursive' => -1,
            ]);
            if (!empty($warninglist)) {
                $warninglistFilter = $warninglist['Warninglist'];
            }
        }
        $this->set('warninglistFilter', $warninglistFilter);

        // Counts for the Proposals / Deleted toggle buttons. Both toggles
        // narrow the list down to what they flag, so each count is the number
        // of rows its filter leaves — over the whole extension set, like the
        // list itself.
        $countedEventIds = $extensionSet['ids'];
        $countedScope = empty($options['flatten']) ? ['Attribute.object_id' => 0] : [];
        $proposedIds = $this->Event->proposedAttributeIds($countedEventIds);
        $proposalCount = empty($proposedIds) ? 0 : $this->Event->Attribute->find('count', [
            'conditions' => [
                'Attribute.event_id' => $countedEventIds,
                'Attribute.id' => $proposedIds,
                'Attribute.deleted' => 0,
            ] + $countedScope,
            'recursive' => -1,
        ]);
        // Standalone "new attribute" proposals are rows of their own.
        $proposalCount += $this->Event->ShadowAttribute->find('count', [
            'conditions' => [
                'ShadowAttribute.event_id' => $countedEventIds,
                'ShadowAttribute.old_id' => 0,
                'ShadowAttribute.deleted' => 0,
            ],
            'recursive' => -1,
        ]);
        $this->set('proposalCount', $proposalCount);
        $this->set('deletedCount', $this->Event->Attribute->find('count', [
            'conditions' => ['Attribute.event_id' => $countedEventIds, 'Attribute.deleted' => 1] + $countedScope,
            'recursive' => -1,
        ]));

        $this->__setAttributeFilterOptions($extensionSet);

        $this->layout = false;
    }

    /**
     * Paginated objects for a given event. Returns JSON
     * with DB-level sorting and pagination. Nested
     * attributes include tags and proposals inline.
     *
     * Supports filters via named params or POST data:
     *   page, limit, sort, direction, deleted, name,
     *   meta-category, searchFor
     *
     * @param int|string $id Event ID or UUID
     */
    public function viewObjects($id = null)
    {
        $user = $this->Auth->user();

        $event = $this->Event->fetchSimpleEvent(
            $user,
            $id,
            ['fields' => [
                'Event.id', 'Event.orgc_id', 'Event.org_id', 'Event.user_id',
                'Event.uuid', 'Event.info', 'Event.extends_uuid',
            ]]
        );
        if (empty($event)) {
            throw new NotFoundException(__('Invalid event'));
        }
        $eventId = $event['Event']['id'];

        $namedParams = $this->request->params['named'];
        $data = $this->request->data;

        $options = [];
        $paramKeys = [
            'page', 'limit', 'sort', 'direction',
            'deleted', 'name', 'object', 'meta-category', 'searchFor', 'proposal',
            'category', 'type', 'tags', 'galaxy', 'org', 'toIDS',
            'correlation', 'feed', 'warning', 'analystData', 'narrower', 'seen', 'distribution', 'focus',
        ];
        foreach ($paramKeys as $key) {
            if (isset($namedParams[$key])) {
                $options[$key] = $namedParams[$key];
            } elseif (isset($data[$key])) {
                $options[$key] = $data[$key];
            }
        }
        $options = $this->__splitTypeFilter($options);

        $extensionSet = $this->__extensionViewContext($user, $event);
        $options['eventIds'] = $extensionSet['ids'];

        $result = $this->Event->fetchPaginatedObjects(
            $user,
            $eventId,
            $options
        );

        if ($this->_isRest()) {
            return $this->RestResponse->viewData(
                $result,
                'json'
            );
        }
        $page      = (int)$result['page'];
        $limit     = (int)$result['limit'];
        $total     = (int)$result['total'];
        $pageCount = $limit > 0 ? (int)ceil($total / $limit) : 0;
        $this->request->params['paging']['Object'] = [
            'page'      => $page,
            'current'   => count($result['Object']),
            'count'     => $total,
            'prevPage'  => $page > 1,
            'nextPage'  => $page < $pageCount,
            'pageCount' => $pageCount,
            'order'     => null,
            'limit'     => $limit,
            // For the sortable headings to know which one is active.
            'options'   => [
                'sort' => $options['sort'] ?? 'timestamp',
                'direction' => strtolower($options['direction'] ?? '') === 'asc' ? 'asc' : 'desc',
            ],
            'paramType' => 'named',
        ];

        $this->set('objects', $result['Object']);
        $objectIds = array_map('intval', array_column($result['Object'], 'id'));
        $this->set('referencesIn', empty($objectIds)
            ? [] : $this->Event->Object->indexReferenceCounts($user, $objectIds)[1]);
        $focusId = null;
        if (!empty($options['focus'])) {
            foreach ($result['Object'] as $object) {
                foreach ($object['Attribute'] ?? [] as $attribute) {
                    if ($attribute['uuid'] === $options['focus']) {
                        $focusId = (int)$attribute['id'];
                        break 2;
                    }
                }
            }
        }
        $this->set('focusId', $focusId);
        $this->set('total', $total);
        $this->set('page', $page);
        $this->set('limit', $limit);
        $this->set('event', $event);
        $this->set('mayModify', $this->__canModifyEvent($event, $user));
        $this->set('proposal', !empty($options['proposal']));

        // Counts for the Proposals / Deleted toggle buttons. Both toggles
        // narrow the list down, so each count is the number of object cards
        // its filter leaves — matching the model's own selection.
        $countedEventIds = $extensionSet['ids'];
        $objectIdsWithProposals =
            $this->Event->objectIdsWithProposals($countedEventIds);
        $this->set('proposalCount', empty($objectIdsWithProposals) ? 0 : $this->Event->Object->find('count', [
            'conditions' => [
                'Object.event_id' => $countedEventIds,
                'Object.id' => $objectIdsWithProposals,
                'Object.deleted' => 0,
            ],
            'recursive' => -1,
        ]));
        $deletedEventIds = $this->Event->eventIdsShowingDeleted(
            $user, $countedEventIds
        ) ?: [-1];
        $deletedOr = ['Object.deleted' => 1];
        $objectIdsWithDeletedAttrs =
            $this->Event->objectIdsWithDeletedAttributes($deletedEventIds);
        if (!empty($objectIdsWithDeletedAttrs)) {
            $deletedOr['Object.id'] = $objectIdsWithDeletedAttrs;
        }
        $this->set('deletedCount', $this->Event->Object->find('count', [
            'conditions' => [
                'Object.event_id' => $deletedEventIds,
                'OR' => $deletedOr,
            ],
            'recursive' => -1,
        ]));
        $this->__setAttributeFilterOptions($extensionSet);
        $this->loadModel('ObjectTemplate');
        $templateNames = $this->ObjectTemplate->find('column', [
            'fields' => ['ObjectTemplate.name'],
            'conditions' => ['ObjectTemplate.active' => 1],
            'unique' => true,
            'order' => ['ObjectTemplate.name' => 'ASC'],
        ]);
        $this->set('templateOptions', array_combine($templateNames, $templateNames));
        $metaCategories = $this->ObjectTemplate->find('column', [
            'fields' => ['ObjectTemplate.meta-category'],
            'conditions' => ['ObjectTemplate.active' => 1],
            'unique' => true,
            'order' => ['ObjectTemplate.meta-category' => 'ASC'],
        ]);
        $this->set('metaCategoryOptions', array_combine($metaCategories, $metaCategories));
        $this->layout = false;
    }

    /**
     * Option lists of the "More filters" panel of an event's attribute and
     * object tabs. Creator Org is only offered when the extended view mixes
     * events of several organisations.
     *
     * @param array $extensionSet see Event::getExtensionEventSet()
     * @return void
     */
    private function __setAttributeFilterOptions(array $extensionSet)
    {
        $this->set($this->Event->Attribute->indexFilterOptions());
        $tag = $this->request->params['named']['tags'] ?? null;
        App::uses('IndexPicker', 'Tools');
        $this->set('filterLabels', IndexPicker::resolve(
            $this->Auth->user(),
            is_string($tag) && $tag !== '' ? ['tag' => [$tag]] : []
        ));
        $orgNames = array_values($this->Event->Orgc->find('list', [
            'fields' => ['Orgc.id', 'Orgc.name'],
            'conditions' => [
                'Orgc.id' => array_column($extensionSet['events'], 'orgc_id'),
            ],
            'order' => ['Orgc.name' => 'ASC'],
        ]));
        $this->set(
            'orgOptions',
            count($orgNames) > 1
                ? ['' => ''] + array_combine($orgNames, $orgNames)
                : []
        );
    }

    /**
     * Paginated standalone attributes for a given event.
     * Returns JSON with DB-level sorting and
     * pagination — no in-memory rearrangement needed.
     *
     * Supports filters via named params or POST data:
     *   page, limit, sort, direction, deleted, category,
     *   type, toIDS, searchFor
     *
     * @param int|string $id Event ID or UUID
     */
    public function viewEventReports($id = null)
    {
        $user = $this->Auth->user();

        $event = $this->Event->fetchSimpleEvent(
            $user,
            $id,
            ['fields' => [
                'Event.id', 'Event.orgc_id', 'Event.org_id', 'Event.user_id',
                'Event.uuid', 'Event.info', 'Event.extends_uuid',
            ]]
        );
        if (empty($event)) {
            throw new NotFoundException(__('Invalid event'));
        }
        $eventId = $event['Event']['id'];

        $namedParams = $this->request->params['named'];
        $data        = $this->request->data;
        $options     = [];
        foreach (
            ['page', 'limit', 'sort', 'direction',
             'deleted', 'searchFor'] as $key
        ) {
            if (isset($namedParams[$key])) {
                $options[$key] = $namedParams[$key];
            } elseif (isset($data[$key])) {
                $options[$key] = $data[$key];
            }
        }

        $extensionSet = $this->__extensionViewContext($user, $event);
        $options['eventIds'] = $extensionSet['ids'];

        $this->loadModel('EventReport');
        $result = $this->EventReport->fetchPaginatedReports(
            $user,
            $eventId,
            $options
        );

        if ($this->_isRest()) {
            return $this->RestResponse->viewData($result, 'json');
        }

        $mayModify = $this->__canModifyEvent($event, $user);

        $page      = $result['page'];
        $limit     = $result['limit'];
        $total     = $result['total'];
        $pageCount = (int) ceil($total / $limit);
        $current   = count($result['EventReport']);

        $this->request->params['paging']['EventReport'] = [
            'page'      => $page,
            'current'   => $current,
            'count'     => $total,
            'prevPage'  => $page > 1,
            'nextPage'  => $page < $pageCount,
            'pageCount' => $pageCount,
            'order'     => null,
            'limit'     => $limit,
            // For the sortable headings to know which one is active.
            'options'   => [
                'sort' => $options['sort'] ?? 'timestamp',
                'direction' => strtolower($options['direction'] ?? '') === 'asc' ? 'asc' : 'desc',
            ],
            'paramType' => 'named',
        ];

        // Attach analyst data to each report so we can display the "Analyst data" column
        $reports = $result['EventReport'];
        if (!empty($reports)) {
            $flatReports = array_map(function ($r) { return $r['EventReport']; }, $reports);
            $flatReports = $this->EventReport->attachAnalystDataBulk($flatReports);
            foreach ($reports as $i => $r) {
                if (isset($flatReports[$i])) {
                    $reports[$i]['EventReport'] = $flatReports[$i];
                }
            }
        }

        $this->set('reports',   $reports);
        $this->set('event',     $event);
        $this->set('mayModify', $mayModify);
        $this->set('total',     $total);
        $this->set('page',      $page);
        $this->set('limit',     $limit);
        $this->layout = false;
    }

    /**
     * The tags of an event that the galaxies card does not draw: every
     * non-galaxy tag, plus the galaxy tags whose cluster this instance cannot
     * resolve - an orphan tag would otherwise vanish from the event view
     * altogether. Shared by the tags card and its relationship modal, so both
     * offer exactly the same list.
     *
     * @param array $eventTags EventTag rows, each containing its Tag
     * @param array $user
     * @return array The subset, reindexed
     */
    private function __cardEventTags(array $eventTags, array $user)
    {
        $galaxyTagNames = [];
        foreach ($eventTags as $et) {
            if (!empty($et['Tag']['is_galaxy'])) {
                $galaxyTagNames[$et['Tag']['id']] = $et['Tag']['name'];
            }
        }

        $resolvedTagNames = [];
        if (!empty($galaxyTagNames)) {
            $this->loadModel('GalaxyCluster');
            $clusters = $this->GalaxyCluster->getClustersByTags(
                $galaxyTagNames, $user, false, false
            );
            foreach ($clusters as $cluster) {
                $tagName = $cluster['GalaxyCluster']['tag_name'] ?? null;
                if ($tagName !== null) {
                    $resolvedTagNames[strtolower($tagName)] = true;
                }
            }
        }

        return array_values(array_filter(
            $eventTags,
            function ($et) use ($resolvedTagNames) {
                if (empty($et['Tag']['is_galaxy'])) {
                    return true;
                }
                /* Orphan galaxy tag: no cluster resolved for it. */
                return !isset(
                    $resolvedTagNames[strtolower($et['Tag']['name'] ?? '')]
                );
            }
        ));
    }

    /**
     * Returns an Overmind-styled HTML fragment listing the plain tags of
     * a given event - every tag that the galaxy card does not render,
     * which includes galaxy tags whose cluster is unknown to this
     * instance. Rendered with layout=false for AJAX injection /
     * post-tag-action refresh.
     *
     * @param int|string $id Event ID or UUID
     */
    public function viewEventTags($id = null)
    {
        $user = $this->Auth->user();
        $event = $this->Event->fetchSimpleEvent(
            $user, $id,
            [
                'fields'  => ['Event.id', 'Event.orgc_id', 'Event.org_id',
                              'Event.user_id', 'Event.uuid', 'Event.info',
                              'Event.extends_uuid'],
                'contain' => [
                    'EventTag' => [
                        'Tag'   => ['order' => false],
                        'order' => false
                    ]
                ],
            ]
        );
        if (empty($event)) {
            throw new NotFoundException(__('Invalid event'));
        }

        $extensionSet = $this->__extensionViewContext($user, $event);
        if (count($extensionSet['ids']) > 1) {
            $event['EventTag'] = $this->__extensionSetEventTags(
                $extensionSet['ids']
            );
        }

        $this->set(
            'eventTags',
            $this->__cardEventTags($event['EventTag'] ?? [], $user)
        );
        $this->set('eventId', $event['Event']['id']);

        $mayModify = $this->__canModifyTag(
            $event, $user
        );
        $this->set('mayModify', $mayModify);
        $this->layout = false;
    }

    /**
     * The ownership card's Marking section on its own, redrawn after the
     * event's tags change.
     *
     * @param int|string $id Event ID or UUID
     */
    public function viewEventMarkings($id = null)
    {
        $user = $this->Auth->user();
        $event = $this->Event->fetchSimpleEvent(
            $user, $id,
            [
                'fields'  => ['Event.id', 'Event.orgc_id', 'Event.org_id',
                              'Event.user_id', 'Event.uuid', 'Event.info',
                              'Event.extends_uuid', 'Event.protected'],
                'contain' => [
                    'EventTag' => [
                        'Tag'   => ['order' => false],
                        'order' => false
                    ]
                ],
            ]
        );
        if (empty($event)) {
            throw new NotFoundException(__('Invalid event'));
        }

        $extensionSet = $this->__extensionViewContext($user, $event);
        if (count($extensionSet['ids']) > 1) {
            $event['EventTag'] = $this->__extensionSetEventTags(
                $extensionSet['ids']
            );
        }

        $markings = $this->__overviewMarkings($user, $event['EventTag'] ?? []);
        if ($this->__canModifyTag($event)) {
            $markings['editUrl'] = $this->baseurl
                . '/events/editEventTags/' . $event['Event']['id'];
        }
        $this->set('markings', $markings);
        $this->layout = false;
    }

    /**
     * Overmind modal for editing the tags attached to an event.
     *
     * GET  → renders the Bootstrap 5 modal: the tag browser of the index
     *        filters, over the global and local tags currently attached.
     * POST → accepts { global_ids: int[], local_ids: int[] } as JSON,
     *        diffs against the current state and calls attach/detach.
     *
     * @param int|string $id Event ID or UUID
     */
    public function editEventTags($id = null)
    {
        $user  = $this->Auth->user();
        $event = $this->Event->fetchSimpleEvent(
            $user, $id,
            [
                'fields'  => [
                    'Event.id', 'Event.orgc_id',
                    'Event.org_id', 'Event.user_id',
                ],
                'contain' => [
                    'EventTag' => [
                        'Tag'   => ['order' => false],
                        'order' => false,
                    ],
                ],
            ]
        );
        if (empty($event)) {
            throw new NotFoundException(__('Invalid event'));
        }
        $mayModify = $this->__canModifyEvent($event, $user);
        $eventId   = (int)$event['Event']['id'];

        /* ── POST: apply the desired tag state ── */
        if ($this->request->is('post')) {
            if (!$mayModify) {
                return new CakeResponse([
                    'body'   => json_encode(['saved' => false,
                                             'errors' => __('Forbidden')]),
                    'status' => 403,
                    'type'   => 'json',
                ]);
            }

            $desiredGlobal = array_values(array_unique(array_filter(
                array_map('intval',
                    (array)($this->request->data['global_ids'] ?? [])))));
            $desiredLocal  = array_values(array_unique(array_filter(
                array_map('intval',
                    (array)($this->request->data['local_ids'] ?? [])))));

            /* Split current non-galaxy event tags by locality */
            $currentGlobal = [];
            $currentLocal  = [];
            foreach ($event['EventTag'] as $et) {
                if (!empty($et['Tag']['is_galaxy'])) {
                    continue;
                }
                if (!empty($et['local'])) {
                    $currentLocal[(int)$et['tag_id']] = true;
                } else {
                    $currentGlobal[(int)$et['tag_id']] = true;
                }
            }

            $toAddGlobal    = array_diff($desiredGlobal, array_keys($currentGlobal));
            $toAddLocal     = array_diff($desiredLocal,  array_keys($currentLocal));
            $toRemoveGlobal = array_diff(array_keys($currentGlobal), $desiredGlobal);
            $toRemoveLocal  = array_diff(array_keys($currentLocal),  $desiredLocal);

            $attachable = $this->Event->EventTag->Tag->attachableTagIdsForUser(
                $user, array_merge($toAddGlobal, $toAddLocal));
            $toAddGlobal = array_filter($toAddGlobal, function ($tagId) use ($attachable) {
                return isset($attachable[$tagId]) && !$attachable[$tagId];
            });
            $toAddLocal = array_filter($toAddLocal, function ($tagId) use ($attachable) {
                return isset($attachable[$tagId]);
            });

            foreach ($toAddGlobal as $tagId) {
                $this->Event->EventTag->attachTagToEvent(
                    $eventId, ['id' => $tagId, 'local' => false]);
            }
            foreach ($toAddLocal as $tagId) {
                $this->Event->EventTag->attachTagToEvent(
                    $eventId, ['id' => $tagId, 'local' => true]);
            }
            foreach ($toRemoveGlobal as $tagId) {
                $this->Event->EventTag->detachTagFromEvent(
                    $eventId, $tagId, false);
            }
            foreach ($toRemoveLocal as $tagId) {
                $this->Event->EventTag->detachTagFromEvent(
                    $eventId, $tagId, true);
            }
            if ($toAddGlobal || $toAddLocal || $toRemoveGlobal || $toRemoveLocal) {
                $this->Event->touch($eventId);
            }

            return new CakeResponse([
                'body'   => json_encode([
                    'saved'   => true,
                    'success' => __('Tags updated.'),
                ]),
                'status' => 200,
                'type'   => 'json',
            ]);
        }

        /* ── GET: the modal browses the tags itself; only the collections come from here ── */
        $this->loadModel('TagCollection');
        $tagCollections = $this->TagCollection->pickerList($user);

        /* Currently attached non-galaxy tags, split by locality (pre-selected) */
        $currentGlobalTags = [];
        $currentLocalTags  = [];
        foreach ($event['EventTag'] as $et) {
            if (!empty($et['Tag']['is_galaxy'])) {
                continue;
            }
            $tag   = $et['Tag'];
            $entry = [
                'id'         => (int)$tag['id'],
                'name'       => $tag['name'],
                'colour'     => !empty($tag['colour']) ? $tag['colour'] : '#0088cc',
                'local_only' => !empty($tag['local_only']),
            ];
            if (!empty($et['local'])) {
                $currentLocalTags[] = $entry;
            } else {
                $currentGlobalTags[] = $entry;
            }
        }

        $this->set('tagCollections',    $tagCollections);
        $this->set('currentGlobalTags', $currentGlobalTags);
        $this->set('currentLocalTags',  $currentLocalTags);
        $this->set('eventId',           $eventId);
        $this->set('mayModify',         $mayModify);
        $openTaxonomy = $this->request->query['taxonomy'] ?? null;
        $this->set('openTaxonomy', is_string($openTaxonomy) ? $openTaxonomy : null);
        $this->layout = false;
    }

    /**
     * Overmind modal that puts one relationship type on a selection of the
     * event's tags.
     *
     * The stock theme edits a relationship one tag at a time, from a pencil on
     * every chip (/tags/modifyTagRelationship/event/<eventTagId>, a generic
     * select whose "custom" entry carries a second free-text field). This is
     * the same write the other way round - the relationship is picked once,
     * then the tags it lands on - which is what a card listing every tag at
     * once wants.
     *
     * GET  -> renders the Bootstrap 5 modal: the object-relationship
     *         vocabulary as a free-text picker, plus the event's attached tags
     *         with the relationship each one currently carries.
     * POST -> accepts { relationship: string, tag_connector_ids: int[] } as
     *         JSON and writes EventTag.relationship_type on those rows. An
     *         empty relationship clears it, which is what the stock modal's
     *         "Unspecified" option does.
     *
     * Only this event's own EventTag rows are offered: an extended view merges
     * the tags of the events it extends, and those rows hang off another event
     * whose tagging permission is its own.
     *
     * @param int|string $id Event ID or UUID
     */
    public function editEventTagRelationships($id = null)
    {
        $user  = $this->Auth->user();
        $event = $this->Event->fetchSimpleEvent(
            $user, $id,
            [
                'fields'  => [
                    'Event.id', 'Event.orgc_id',
                    'Event.org_id', 'Event.user_id',
                ],
                'contain' => [
                    'EventTag' => [
                        'Tag'   => ['order' => false],
                        'order' => false,
                    ],
                ],
            ]
        );
        if (empty($event)) {
            throw new NotFoundException(__('Invalid event'));
        }
        $eventId = (int)$event['Event']['id'];

        /* Tagging is granted per locality: a host-org user who cannot touch
           the event at all may still own its local tags. */
        $mayModify = [
            0 => $this->__canModifyTag($event, false),
            1 => $this->__canModifyTag($event, true),
        ];

        /* The rows the card shows are the rows this modal may write. */
        $rows = [];
        foreach ($this->__cardEventTags($event['EventTag'] ?? [], $user) as $et) {
            $rows[(int)$et['id']] = $et;
        }

        /* ── POST: one relationship onto the selected rows ── */
        if ($this->request->is('post')) {
            return $this->_applyTagRelationships(
                $this->Event->EventTag,
                $rows,
                function (array $row) use ($mayModify) {
                    return !empty($mayModify[empty($row['local']) ? 0 : 1]);
                }
            );
        }

        /* ── GET: the tags to apply a relationship to ── */
        $tags = [];
        foreach ($rows as $eventTagId => $et) {
            $tags[] = [
                'connector_id' => $eventTagId,
                'id'           => (int)$et['Tag']['id'],
                'name'         => $et['Tag']['name'],
                'colour'       => !empty($et['Tag']['colour'])
                    ? $et['Tag']['colour'] : '#0088cc',
                'local'        => !empty($et['local']),
                'relationship' => (string)($et['relationship_type'] ?? ''),
                'editable'     => !empty($mayModify[empty($et['local']) ? 0 : 1]),
            ];
        }
        usort($tags, function ($a, $b) {
            return strnatcasecmp($a['name'], $b['name']);
        });

        $this->set('eventTags', $tags);
        $this->set(
            'relationshipOptions',
            $this->_tagRelationshipVocabulary(array_column($tags, 'relationship'))
        );
        $this->set('eventId',   $eventId);
        $this->set('mayModify', $mayModify[0] || $mayModify[1]);
        $this->layout = false;
    }

    /**
     * Overmind modal that puts one relationship type on a selection of the
     * event's galaxy clusters - the galaxies-card counterpart of
     * editEventTagRelationships(), and the same write: a cluster rides on an
     * EventTag row like any tag, so the relationship is that row's
     * relationship_type.
     *
     * Only the clusters this instance can resolve are offered, which is
     * exactly what the galaxies card draws; an orphan galaxy tag is listed by
     * the tags modal instead. As there, only this event's own rows are
     * offered - an extended view merges the tags of the events it extends.
     *
     * @param int|string $id Event ID or UUID
     */
    public function editEventGalaxyRelationships($id = null)
    {
        $user  = $this->Auth->user();
        $event = $this->Event->fetchSimpleEvent(
            $user, $id,
            [
                'fields'  => [
                    'Event.id', 'Event.orgc_id',
                    'Event.org_id', 'Event.user_id',
                ],
                'contain' => [
                    'EventTag' => [
                        'Tag'   => ['order' => false],
                        'order' => false,
                    ],
                ],
            ]
        );
        if (empty($event)) {
            throw new NotFoundException(__('Invalid event'));
        }
        $eventId = (int)$event['Event']['id'];

        /* Tagging is granted per locality: a host-org user who cannot touch
           the event at all may still own its local clusters. */
        $mayModify = [
            0 => $this->__canModifyTag($event, false),
            1 => $this->__canModifyTag($event, true),
        ];

        $clustersByTagId = $this->_clustersByTagId(
            $event['EventTag'] ?? [], $user
        );
        $rows = [];
        $clusterByRow = [];
        foreach ($event['EventTag'] ?? [] as $et) {
            $tagId = $et['Tag']['id'] ?? null;
            if (empty($et['Tag']['is_galaxy'])
                || !isset($clustersByTagId[$tagId])) {
                continue;
            }
            $connectorId = (int)$et['id'];
            $rows[$connectorId] = $et;
            $clusterByRow[$connectorId] = $clustersByTagId[$tagId];
        }

        /* ── POST: one relationship onto the selected rows ── */
        if ($this->request->is('post')) {
            return $this->_applyTagRelationships(
                $this->Event->EventTag,
                $rows,
                function (array $row) use ($mayModify) {
                    return !empty($mayModify[empty($row['local']) ? 0 : 1]);
                },
                'galaxy'
            );
        }

        /* ── GET: the clusters to apply a relationship to ── */
        $clusters = [];
        foreach ($rows as $connectorId => $et) {
            $cluster = $clusterByRow[$connectorId];
            $clusters[] = [
                'connector_id' => $connectorId,
                'id'           => (int)$cluster['id'],
                'name'         => $cluster['value'],
                'galaxy'       => $cluster['Galaxy']['name'] ?? '',
                'local'        => !empty($et['local']),
                'relationship' => (string)($et['relationship_type'] ?? ''),
                'editable'     => !empty($mayModify[empty($et['local']) ? 0 : 1]),
            ];
        }
        /* Grouped the way the card groups them, galaxy first. */
        usort($clusters, function ($a, $b) {
            return strnatcasecmp($a['galaxy'], $b['galaxy'])
                ?: strnatcasecmp($a['name'], $b['name']);
        });

        $this->set('eventClusters', $clusters);
        $this->set(
            'relationshipOptions',
            $this->_tagRelationshipVocabulary(array_column($clusters, 'relationship'))
        );
        $this->set('eventId',   $eventId);
        $this->set('mayModify', $mayModify[0] || $mayModify[1]);
        $this->layout = false;
    }

    /**
     * Returns an Overmind-styled HTML fragment listing the
     * galaxy clusters attached to a given event, grouped by
     * galaxy. Rendered with layout=false for AJAX injection.
     *
     * @param int|string $id Event ID or UUID
     */
    public function viewEventGalaxies($id = null)
    {
        $user = $this->Auth->user();
        $event = $this->Event->fetchSimpleEvent(
            $user, $id,
            [
                'fields'  => ['Event.id', 'Event.orgc_id',
                              'Event.org_id', 'Event.user_id',
                              'Event.uuid', 'Event.info',
                              'Event.extends_uuid'],
                'contain' => [
                    'EventTag' => [
                        'Tag'   => ['order' => false],
                        'order' => false
                    ]
                ],
            ]
        );
        if (empty($event)) {
            throw new NotFoundException(__('Invalid event'));
        }

        $extensionSet = $this->__extensionViewContext($user, $event);
        if (count($extensionSet['ids']) > 1) {
            $event['EventTag'] = $this->__extensionSetEventTags(
                $extensionSet['ids']
            );
        }

        $clustersByTagId = $this->_clustersByTagId(
            $event['EventTag'], $user
        );

        $galaxies = [];
        foreach ($event['EventTag'] as $et) {
            $tagId = $et['Tag']['id'];
            if (empty($et['Tag']['is_galaxy'])
                || !isset($clustersByTagId[$tagId])) {
                continue;
            }
            $cluster = $clustersByTagId[$tagId];
            $galaxyId = $cluster['Galaxy']['id'];
            $cluster['event_tag_id'] = $et['id'];
            $cluster['event_id'] = $et['event_id'] ?? null;
            $cluster['local'] = $et['local'] ?? false;
            $cluster['relationship_type'] =
                !empty($et['relationship_type'])
                ? $et['relationship_type']
                : false;
            if (isset($galaxies[$galaxyId])) {
                unset($cluster['Galaxy']);
                $galaxies[$galaxyId]['GalaxyCluster'][] = $cluster;
            } else {
                $galaxies[$galaxyId] = $cluster['Galaxy'];
                unset($cluster['Galaxy']);
                $galaxies[$galaxyId]['GalaxyCluster'] = [$cluster];
            }
        }
        $galaxies = array_values($galaxies);

        $this->set('galaxies',  $galaxies);
        $this->set('eventId',   $event['Event']['id']);
        $this->set('mayModify', $this->__canModifyEvent(
            $event, $user
        ));
        $this->layout = false;
    }

    /**
     * Overmind modal for editing the galaxy clusters attached to an event.
     *
     * GET  → renders the Bootstrap 5 modal with a TomSelect (remote search
     *        over all clusters) pre-selected with the current clusters.
     * POST → accepts { cluster_ids: int[] } (GalaxyCluster.id), diffs against
     *        the current state and attaches/detaches via the Galaxy model.
     *
     * @param int|string $id Event ID or UUID
     */
    public function editEventGalaxies($id = null)
    {
        $user  = $this->Auth->user();
        $event = $this->Event->fetchSimpleEvent(
            $user, $id,
            [
                'fields'  => [
                    'Event.id', 'Event.orgc_id',
                    'Event.org_id', 'Event.user_id',
                ],
                'contain' => [
                    'EventTag' => [
                        'Tag'   => ['order' => false],
                        'order' => false,
                    ],
                ],
            ]
        );
        if (empty($event)) {
            throw new NotFoundException(__('Invalid event'));
        }
        $mayModify = $this->__canModifyEvent($event, $user);
        $eventId   = (int)$event['Event']['id'];

        /* Current galaxy clusters attached to the event, split by locality */
        $galaxyTagNames = [];
        foreach ($event['EventTag'] as $et) {
            if (!empty($et['Tag']['is_galaxy'])) {
                $galaxyTagNames[$et['Tag']['id']] = $et['Tag']['name'];
            }
        }
        $this->loadModel('GalaxyCluster');
        $currentGlobalClusters = [];
        $currentLocalClusters  = [];
        $currentGlobalIds      = [];
        $currentLocalIds       = [];
        if (!empty($galaxyTagNames)) {
            $clusters = $this->GalaxyCluster->getClustersByTags(
                $galaxyTagNames, $user, true, false
            );
            $clustersByTagId = array_column(
                array_column($clusters, 'GalaxyCluster'), null, 'tag_id'
            );
            foreach ($event['EventTag'] as $et) {
                if (empty($et['Tag']['is_galaxy'])) {
                    continue;
                }
                $tagId = $et['Tag']['id'];
                if (!isset($clustersByTagId[$tagId])) {
                    continue;
                }
                $gc         = $clustersByTagId[$tagId];
                $cid        = (int)$gc['id'];
                $galaxyName = $gc['Galaxy']['name'] ?? '';
                $entry = [
                    'id'       => $cid,
                    'name'     => $gc['value'],
                    'galaxy'   => $galaxyName,
                    'hue'      => GalaxyColour::hue($galaxyName),
                    'tag_name' => $gc['tag_name'],
                ];
                if (!empty($et['local'])) {
                    $currentLocalClusters[] = $entry;
                    $currentLocalIds[]      = $cid;
                } else {
                    $currentGlobalClusters[] = $entry;
                    $currentGlobalIds[]      = $cid;
                }
            }
        }

        /* ── POST: apply the desired cluster state ── */
        if ($this->request->is('post')) {
            if (!$mayModify) {
                return new CakeResponse([
                    'body'   => json_encode(['saved' => false,
                                             'errors' => __('Forbidden')]),
                    'status' => 403,
                    'type'   => 'json',
                ]);
            }

            $desiredGlobal = array_values(array_unique(array_filter(
                array_map('intval',
                    (array)($this->request->data['global_ids'] ?? [])))));
            $desiredLocal  = array_values(array_unique(array_filter(
                array_map('intval',
                    (array)($this->request->data['local_ids'] ?? [])))));

            $toAddGlobal    = array_diff($desiredGlobal, $currentGlobalIds);
            $toAddLocal     = array_diff($desiredLocal,  $currentLocalIds);
            $toRemoveGlobal = array_diff($currentGlobalIds, $desiredGlobal);
            $toRemoveLocal  = array_diff($currentLocalIds,  $desiredLocal);

            $this->loadModel('Galaxy');
            try {
                /*
                 * Detach before attaching: attachCluster() refuses to attach a
                 * cluster whose tag is already on the event (regardless of the
                 * local flag), so a global→local move must remove the old row
                 * first.
                 */
                foreach (array_merge($toRemoveGlobal, $toRemoveLocal) as $cid) {
                    $this->Galaxy->detachCluster(
                        $user, 'event', $eventId, $cid
                    );
                }
                if (!empty($toAddGlobal) || !empty($toAddLocal)) {
                    $target = $this->Galaxy->fetchTarget($user, 'event', $eventId);
                    if (empty($target)) {
                        throw new NotFoundException(__('Invalid event'));
                    }
                    foreach ($toAddGlobal as $cid) {
                        $this->Galaxy->attachCluster(
                            $user, 'event', $target, $cid, false
                        );
                    }
                    foreach ($toAddLocal as $cid) {
                        $this->Galaxy->attachCluster(
                            $user, 'event', $target, $cid, true
                        );
                    }
                }
            } catch (Exception $e) {
                return new CakeResponse([
                    'body'   => json_encode(['saved'  => false,
                                             'errors' => $e->getMessage()]),
                    'status' => 200,
                    'type'   => 'json',
                ]);
            }

            return new CakeResponse([
                'body'   => json_encode([
                    'saved'   => true,
                    'success' => __('Galaxy clusters updated.'),
                ]),
                'status' => 200,
                'type'   => 'json',
            ]);
        }

        /* ── GET: build the modal ── */
        $this->set('currentGlobalClusters', $currentGlobalClusters);
        $this->set('currentLocalClusters',  $currentLocalClusters);
        $this->set('eventId',               $eventId);
        $this->set('mayModify',             $mayModify);
        $this->layout = false;
    }

    /**
     * JSON search over galaxy clusters, used by the edit-galaxies modal's
     * TomSelect remote loader. Returns up to 50 matches for ?q=, each as
     * { id: GalaxyCluster.id, name: value, galaxy: galaxy name }.
     */
    public function searchGalaxyClusters()
    {
        $user     = $this->Auth->user();
        $q        = trim((string)($this->request->query('q') ?? ''));
        $galaxyId = (int)($this->request->query('galaxy_id') ?? 0);

        $this->loadModel('GalaxyCluster');
        $conditions = [
            'GalaxyCluster.deleted' => false,
            'OR' => [
                'GalaxyCluster.published' => true,
                'GalaxyCluster.default'   => true,
            ],
        ];
        $search = $this->GalaxyCluster->valueSearchConditions($q);
        if (!empty($search)) {
            $conditions['AND'] = $search;
        }
        if ($galaxyId > 0) {
            $conditions['GalaxyCluster.galaxy_id'] = $galaxyId;
        }

        $clusters = $this->GalaxyCluster->fetchGalaxyClusters($user, [
            'conditions' => $conditions,
            'contain'    => ['Galaxy' => ['fields' => ['id', 'name']]],
            'fields'     => ['GalaxyCluster.id', 'GalaxyCluster.value',
                             'GalaxyCluster.galaxy_id'],
            'order'      => ['GalaxyCluster.value asc'],
            'limit'      => 50,
        ]);

        $items = [];
        foreach ($clusters as $c) {
            $gc         = $c['GalaxyCluster'];
            $galaxyName = $gc['Galaxy']['name'] ?? '';
            $items[] = [
                'id'     => (int)$gc['id'],
                'name'   => $gc['value'],
                'galaxy' => $galaxyName,
                'hue'    => GalaxyColour::hue($galaxyName),
            ];
        }

        return new CakeResponse([
            'body'   => json_encode($items),
            'status' => 200,
            'type'   => 'json',
        ]);
    }

    /**
     * The event's galaxy clusters as flat rows, each carrying its Galaxy.
     *
     * @param array $event as __eventLabels() leaves it
     * @return array
     */
    private function __flattenClusters(array $event)
    {
        $clusters = [];
        foreach ($event['Galaxy'] ?? [] as $galaxy) {
            $meta = $galaxy;
            unset($meta['GalaxyCluster']);
            foreach ($galaxy['GalaxyCluster'] ?? [] as $cluster) {
                $cluster['Galaxy'] = $meta;
                $clusters[] = $cluster;
            }
        }
        return $clusters;
    }

    /**
     * A comma-separated `type` filter as a list: the overview opens a tab
     * filtered to every type of one inventory group.
     */
    private function __splitTypeFilter(array $options)
    {
        if (isset($options['type']) && is_string($options['type']) && strpos($options['type'], ',') !== false) {
            $options['type'] = array_values(array_filter(explode(',', $options['type']), 'strlen'));
        }
        return $options;
    }

    private function __overviewEvent($id)
    {
        $event = $this->Event->fetchSimpleEvent($this->Auth->user(), $id, [
            'fields' => [
                'Event.id', 'Event.uuid', 'Event.info', 'Event.org_id',
                'Event.orgc_id', 'Event.timestamp', 'Event.distribution',
                'Event.sharing_group_id', 'Event.attribute_count',
                'Event.user_id', 'Event.extends_uuid',
            ],
        ]);
        if (empty($event)) {
            throw new NotFoundException(__('Invalid event'));
        }
        return $event;
    }

    /**
     * The overview's indicator inventory: counts by group and type,
     * detection-ready against context-only, objects by template, and how
     * many indicators are shared more narrowly than the event.
     *
     * @param int|string $id Event ID or UUID
     */
    public function viewEventInventory($id = null)
    {
        $user = $this->Auth->user();
        $event = $this->__overviewEvent($id);
        $tool = new EventOverviewTool();
        $extensionSet = $this->__extensionViewContext($user, $event);
        if (count($extensionSet['ids']) > 1) {
            $parts = [];
            foreach ($extensionSet['ids'] as $memberId) {
                $member = (int)$memberId === (int)$event['Event']['id']
                    ? $event
                    : $this->__overviewEvent($memberId);
                $parts[(int)$memberId] = $tool->inventory($user, $member['Event'], $event['Event']);
            }
            $inventory = EventOverviewTool::mergeInventories($parts);
        } else {
            $inventory = $tool->inventory($user, $event['Event']);
        }
        if ($this->_isRest()) {
            return $this->RestResponse->viewData($inventory, 'json');
        }
        $this->set('inventory', $inventory);
        $this->set('event', $event);
        $this->layout = false;
    }

    /**
     * The overview's object views: the Value Intelligence renderers drawn
     * from the event's own objects (and its extensions', in extended view).
     *
     * @param int|string $id Event ID or UUID
     */
    public function viewEventObjectViews($id = null)
    {
        $user = $this->Auth->user();
        $event = $this->__overviewEvent($id);
        $events = [$event['Event']];
        foreach ($this->__extensionViewContext($user, $event)['ids'] as $memberId) {
            if ((int)$memberId !== (int)$event['Event']['id']) {
                $events[] = $this->__overviewEvent($memberId)['Event'];
            }
        }
        $views = (new EventObjectViewsTool())->views($user, $events);
        if ($this->_isRest()) {
            return $this->RestResponse->viewData($views, 'json');
        }
        $this->set('views', $views);
        $this->set('event', $event);
        $this->layout = false;
    }

    /**
     * The overview's context rows, including the labels found only on the
     * event's indicators. Past EventOverviewTool::ROLLUP_LIMIT attributes
     * that roll-up waits for `rollup:1`, unless a cached one exists.
     *
     * @param int|string $id Event ID or UUID
     */
    public function viewEventContext($id = null)
    {
        $user = $this->Auth->user();
        $event = $this->__overviewEvent($id);
        $extensionSet = $this->__extensionViewContext($user, $event);
        $setIds = count($extensionSet['ids']) > 1 ? $extensionSet['ids'] : null;
        $event = $this->__eventLabels($event, $user, $setIds);

        $tool = new EventOverviewTool();
        $force = !empty($this->request->params['named']['rollup']);
        $split = $tool->rollupSplit($user, $event['Event'], $force);
        foreach (array_slice($setIds ?? [], 1) as $relativeId) {
            if ($split === null) {
                break;
            }
            $relative = $this->__overviewEvent($relativeId);
            $part = $tool->rollupSplit($user, $relative['Event'], $force);
            if ($part === null) {
                $split = null;
                break;
            }
            foreach ($part as $tagId => $counts) {
                $split[$tagId] = [
                    ($split[$tagId][0] ?? 0) + $counts[0],
                    ($split[$tagId][1] ?? 0) + $counts[1],
                ];
            }
        }
        $rollup = $split === null ? null : array_map('array_sum', $split);

        list($rollupTags, $rollupClusters) = $this->__rollupLabels(array_keys($rollup ?? []), $user);

        $this->loadModel('AnalystProfile');
        $profile = $this->AnalystProfile->resolveFor($user);
        $pivotLabels = $this->AnalystProfile->pivotLabels(
            $user, ValueLabelPriority::planFor($profile)
        );
        $rows = EventContextTool::rows(
            $event['EventTag'], $this->__flattenClusters($event),
            $rollup, $rollupTags, $rollupClusters, $profile,
            $pivotLabels['permitted']
        );
        if ($this->_isRest()) {
            return $this->RestResponse->viewData($rows, 'json');
        }
        $ownTags = $setIds ? $this->__ownEventTags($event) : $event['EventTag'];
        $this->loadModel('Taxonomy');
        $this->set('tagConflicts', $this->Taxonomy->checkIfTagInconsistencies($ownTags));
        $this->set('missingTaxonomies', $this->Event->missingTaxonomies(['EventTag' => $ownTags]));
        $this->set('rows', $rows);
        $this->set('inObjects', array_map(function ($counts) {
            return $counts[1];
        }, $split ?? []));
        $this->set('rolledUp', $rollup !== null);
        $this->set('profileName', $profile['name'] ?? null);
        $this->set('profileId', $profile['id'] ?? null);
        $this->set('event', $event);
        $this->set('mayModify', $this->__canModifyEvent($event, $user));
        $this->layout = false;
    }

    /**
     * The tags behind a roll-up the user may see, and the clusters its
     * galaxy tags resolve to.
     *
     * @param array $tagIds
     * @param array $user
     * @return array [tag id => Tag row, tag id => GalaxyCluster row carrying Galaxy]
     */
    private function __rollupLabels(array $tagIds, array $user)
    {
        $rollupTags = [];
        $rollupClusters = [];
        if (empty($tagIds)) {
            return [$rollupTags, $rollupClusters];
        }
        $tags = $this->Event->EventTag->Tag->find('all', [
            'recursive' => -1,
            'conditions' => ['Tag.id' => $tagIds],
        ]);
        $galaxyNames = [];
        foreach ($tags as $tag) {
            $tag = $tag['Tag'];
            if (!$this->_isSiteAdmin() && !empty($tag['org_id']) && (int)$tag['org_id'] !== (int)$user['org_id']) {
                continue;
            }
            $rollupTags[(int)$tag['id']] = $tag;
            if (!empty($tag['is_galaxy'])) {
                $galaxyNames[(int)$tag['id']] = $tag['name'];
            }
        }
        if (!empty($galaxyNames)) {
            $this->loadModel('GalaxyCluster');
            $clusters = $this->GalaxyCluster->getClustersByTags($galaxyNames, $user, true, false);
            foreach ($clusters as $cluster) {
                $cluster = $cluster['GalaxyCluster'];
                if (!empty($cluster['tag_id'])) {
                    $rollupClusters[(int)$cluster['tag_id']] = $cluster;
                }
            }
        }
        return [$rollupTags, $rollupClusters];
    }

    /**
     * The clusters an event and, once rolled up, its indicators carry, each
     * with the events carrying it at event level and the indicator counts
     * per event of an extension set.
     *
     * @param array $user
     * @param array $event as __overviewEvent() returns it
     * @return array [hits, rolled up (bool), extension set]
     */
    private function __matrixHits(array $user, array $event)
    {
        $selfId = (int)$event['Event']['id'];
        $extensionSet = $this->__extensionViewContext($user, $event);
        $setIds = count($extensionSet['ids']) > 1 ? array_map('intval', $extensionSet['ids']) : null;
        $labelled = $this->__eventLabels($event, $user, $setIds);

        $tool = new EventOverviewTool();
        $force = !empty($this->request->params['named']['rollup']);
        $rollups = [];
        foreach ($setIds ?? [$selfId] as $memberId) {
            $member = $memberId === $selfId ? $event : $this->__overviewEvent($memberId);
            $part = $tool->rollupSplit($user, $member['Event'], $force);
            if ($part === null) {
                $rollups = null;
                break;
            }
            $rollups[$memberId] = $part;
        }

        $hits = [];
        foreach ($this->__flattenClusters($labelled) as $cluster) {
            $hits[(int)$cluster['tag_id']] = [
                'cluster' => $cluster,
                'event' => [(int)($cluster['event_id'] ?? $selfId)],
                'indicators' => [],
            ];
        }
        if (!empty($rollups)) {
            $tagIds = [];
            foreach ($rollups as $part) {
                $tagIds += $part;
            }
            list($rollupTags, $rollupClusters) = $this->__rollupLabels(array_keys($tagIds), $user);
            foreach ($rollups as $memberId => $part) {
                foreach ($part as $tagId => $counts) {
                    if (empty($rollupTags[$tagId]) || !empty($rollupTags[$tagId]['hide_tag'])) {
                        continue;
                    }
                    if (!isset($hits[$tagId])) {
                        if (empty($rollupClusters[$tagId])) {
                            continue;
                        }
                        $hits[$tagId] = ['cluster' => $rollupClusters[$tagId], 'event' => [], 'indicators' => []];
                    }
                    $hits[$tagId]['indicators'][$memberId] = $counts[0] + $counts[1];
                    $hits[$tagId]['loose'][$memberId] = $counts[0];
                }
            }
        }
        $hits = array_values($hits);
        return [$hits, $rollups !== null, $extensionSet];
    }

    /**
     * @param array $extensionSet
     * @return array event id => role, info, org, palette, for the other events
     */
    private function __matrixOrigins(array $extensionSet)
    {
        $origins = [];
        foreach ($extensionSet['events'] as $member) {
            if ($member['role'] === 'self') {
                continue;
            }
            $origins[(int)$member['id']] = [
                'role' => $member['role'],
                'info' => $member['info'],
                'org' => $member['Orgc']['name'] ?? null,
                'palette' => $member['palette'],
            ];
        }
        return $origins;
    }

    /**
     * The overview's compact galaxy matrix: the techniques of every matrix
     * galaxy found on the event or its indicators, by tactic. Shares the
     * Context card's roll-up and its `rollup:1` gate.
     *
     * @param int|string $id Event ID or UUID
     */
    public function viewEventMatrix($id = null)
    {
        $user = $this->Auth->user();
        $event = $this->__overviewEvent($id);
        $selfId = (int)$event['Event']['id'];
        list($hits, $rolledUp, $extensionSet) = $this->__matrixHits($user, $event);
        $this->loadModel('Galaxy');
        $parentNames = $this->Galaxy->matrixParentNames(EventMatrixTool::missingParents($hits), $user);
        $matrix = [
            'rolledUp' => $rolledUp,
            'galaxies' => EventMatrixTool::compact($hits, $selfId, $parentNames),
            'origins' => $this->__matrixOrigins($extensionSet),
        ];
        if ($this->_isRest()) {
            $matrix['origins'] = (object)$matrix['origins'];
            return $this->RestResponse->viewData($matrix, 'json');
        }
        $this->set('matrix', $matrix);
        $this->set('event', $event);
        $this->layout = false;
    }

    /**
     * One matrix galaxy in full for the overview's matrix modal: its tabs
     * with the event's technique count in each, and one tab (`?tab=`, the
     * busiest by default) with every technique.
     *
     * @param int|string $id Event ID or UUID
     * @param int $galaxyId
     */
    public function viewEventGalaxyMatrix($id = null, $galaxyId = null)
    {
        $user = $this->Auth->user();
        $event = $this->__overviewEvent($id);
        $this->loadModel('Galaxy');
        $galaxy = $this->Galaxy->find('first', [
            'recursive' => -1,
            'conditions' => ['Galaxy.id' => (int)$galaxyId, $this->Galaxy->buildConditions($user)],
        ]);
        if (empty($galaxy) || !EventMatrixTool::isMatrixGalaxy($galaxy['Galaxy'])) {
            throw new NotFoundException(__('Invalid galaxy'));
        }
        $skeleton = $this->Galaxy->matrixSkeleton($user, $galaxy['Galaxy']);
        list($hits, $rolledUp, $extensionSet) = $this->__matrixHits($user, $event);
        $tab = $this->request->query('tab');
        $matrix = EventMatrixTool::full(
            $skeleton, $galaxy['Galaxy'], $hits, $event['Event']['id'], is_string($tab) ? $tab : null
        );
        $matrix['rolledUp'] = $rolledUp;
        $matrix['origins'] = $this->__matrixOrigins($extensionSet);
        if ($this->_isRest()) {
            $matrix['origins'] = (object)$matrix['origins'];
            return $this->RestResponse->viewData($matrix, 'json');
        }
        $this->set('matrix', $matrix);
        $this->set('event', $event);
        $this->layout = false;
    }

    /**
     * The event's referencing objects, as the Pivot Explorer reads an
     * event, for the overview's graph card. Too many to draw returns the
     * count alone.
     *
     * @param int|string $id Event ID or UUID
     */
    public function viewEventOverviewGraph($id = null)
    {
        $user = $this->Auth->user();
        $event = $this->Event->fetchSimpleEvent($user, $id, [
            'contain' => ['Org', 'Orgc'],
        ]);
        if (empty($event)) {
            throw new NotFoundException(__('Invalid event'));
        }
        $extensionSet = $this->__extensionViewContext($user, $event);
        $merged = count($extensionSet['ids']) > 1;
        $tool = new EventOverviewTool();
        $graph = $tool->graph($user, $event, $merged ? $extensionSet['ids'] : null);
        if ($merged) {
            $graph['origins'] = [];
            foreach ($extensionSet['events'] as $member) {
                if ($member['role'] === 'self') {
                    continue;
                }
                $graph['origins'][(int)$member['id']] = [
                    'role' => $member['role'],
                    'color' => $member['palette']['badgeBorder'],
                    'title' => sprintf(
                        '#%d %s%s',
                        (int)$member['id'],
                        $member['info'],
                        empty($member['Orgc']['name']) ? '' : ' · ' . $member['Orgc']['name']
                    ),
                ];
            }
        }
        return $this->RestResponse->viewData($graph, 'json');
    }

    /**
     * The overview's first recorded change and modification map, over the
     * attributes and objects the user may see.
     *
     * @param int|string $id Event ID or UUID
     */
    public function viewEventActivity($id = null)
    {
        $event = $this->__overviewEvent($id);
        $tool = new EventOverviewTool();
        $activity = $tool->activity($this->Auth->user(), $event['Event']);
        $histogram = EventOverviewTool::activityHistogram($activity, date('Y-m-d'));
        if ($this->_isRest()) {
            return $this->RestResponse->viewData(
                ['first' => $activity['first'], 'histogram' => $histogram],
                'json'
            );
        }
        $this->set('first', $activity['first']);
        $this->set('histogram', $histogram);
        $this->set('event', $event);
        $this->layout = false;
    }

    /**
     * The Timeline tab's data, as JSON: how many attributes and objects are
     * seen across the event's span, and those seen within a window of it.
     *
     * Query: from, to (`Y-m-d`), q, kind (attribute|object) or kinds[]
     * (attribute, object, analyst: the rows shown), types[], objects[],
     * categories[], events[]; or object (an object id) for that object's
     * dated attributes alone. Honours extended:1 / extending:1.
     *
     * @param int|string $id Event ID or UUID
     */
    public function viewEventTimeline($id = null)
    {
        $user = $this->Auth->user();
        $event = $this->__overviewEvent($id);
        $extensionSet = $this->__extensionViewContext($user, $event);
        $members = [];
        foreach ($extensionSet['ids'] as $memberId) {
            $members[] = (int)$memberId === (int)$event['Event']['id']
                ? $event['Event']
                : $this->__overviewEvent($memberId)['Event'];
        }
        $tool = new EventSeenTimelineTool();
        $query = $this->request->query;

        if (isset($query['object'])) {
            $children = $tool->objectChildren($user, $members, (int)$query['object'], [
                'basis' => $query['basis'] ?? null,
            ]);
            if ($children === null) {
                throw new NotFoundException(__('Invalid object'));
            }
            return $this->RestResponse->viewData($children, 'json');
        }

        $list = function ($key) use ($query) {
            $values = $query[$key] ?? [];
            return array_values(array_filter(
                array_map('strval', is_array($values) ? $values : [$values]),
                'strlen'
            ));
        };
        $timeline = $tool->timeline($user, $members, [
            'basis' => $query['basis'] ?? null,
            'from' => $query['from'] ?? null,
            'to' => $query['to'] ?? null,
            'q' => isset($query['q']) ? (string)$query['q'] : null,
            'kind' => $query['kind'] ?? null,
            'kinds' => isset($query['kinds']) ? $list('kinds') : null,
            'types' => $list('types'),
            'objects' => $list('objects'),
            'categories' => $list('categories'),
            'events' => $list('events'),
        ], gmdate('Y-m-d'));

        $mayModify = [];
        foreach ($members as $member) {
            $mayModify[(int)$member['id']] = $this->__canModifyEvent(['Event' => $member]);
        }
        $timeline['events'] = [];
        foreach ($extensionSet['events'] as $memberId => $member) {
            $timeline['events'][(int)$memberId] = [
                'id' => (int)$member['id'],
                'uuid' => $member['uuid'],
                'info' => $member['info'],
                'role' => $member['role'],
                'color' => $member['palette']['badgeBorder'] ?? null,
                'may_modify' => $mayModify[(int)$memberId] ?? false,
            ];
        }
        return $this->RestResponse->viewData($timeline, 'json');
    }

    /**
     * Returns an HTML fragment listing attachment and
     * malware-sample attributes for a given event.
     * Rendered with layout=false for AJAX injection.
     *
     * @param int|string $id Event ID or UUID
     */
    public function viewAttachments($id = null)
    {
        $user = $this->Auth->user();
        $event = $this->Event->fetchSimpleEvent(
            $user,
            $id,
            ['fields' => [
                'Event.id', 'Event.orgc_id', 'Event.org_id', 'Event.user_id',
            ]]
        );
        if (empty($event)) {
            throw new NotFoundException(__('Invalid event'));
        }

        $this->loadModel('MispAttribute');
        $rows = $this->MispAttribute->fetchAttributes($user, [
            'conditions' => [
                'Attribute.event_id' => $event['Event']['id'],
                'Attribute.type'     => ['attachment', 'malware-sample'],
                'Attribute.deleted'  => 0,
            ],
            'fields' => [
                'Attribute.id', 'Attribute.uuid',
                'Attribute.type', 'Attribute.category',
                'Attribute.value', 'Attribute.comment',
                'Attribute.timestamp', 'Attribute.distribution',
                'Attribute.object_id',
            ],
            'flatten' => true,
        ]);

        $attachments = array_column($rows, 'Attribute');

        // Attachments uploaded as malware samples 
        $objectIds = array_values(array_unique(array_filter(array_map(
            function ($att) {
                return (int)($att['object_id'] ?? 0);
            },
            $attachments
        ))));

        $objectDistribution = [];
        if (!empty($objectIds)) {
            $objects = $this->MispAttribute->Object->find('all', [
                'recursive'  => -1,
                'conditions' => ['Object.id' => $objectIds],
                'fields'     => ['Object.id', 'Object.distribution'],
            ]);
            foreach ($objects as $object) {
                $objectDistribution[(int)$object['Object']['id']] =
                    (int)$object['Object']['distribution'];
            }
        }

        foreach ($attachments as &$attachment) {
            $objectId = (int)($attachment['object_id'] ?? 0);
            if ($objectId !== 0 && isset($objectDistribution[$objectId])) {
                $attachment['distribution'] = $objectDistribution[$objectId];
            }
        }
        unset($attachment);

        if ($this->_isRest()) {
            return $this->RestResponse->viewData(
                $attachments, 'json'
            );
        }

        $this->set('attachments', $attachments);
        $this->set('event',       $event);
        $this->layout = false;
    }

    /**
     * The event's pictures: image attachments the user can see, loose or in
     * an object, in creation order.
     *
     * @param int|string $id Event ID or UUID
     * @return CakeResponse
     */
    public function viewEventPictures($id = null)
    {
        $user = $this->Auth->user();
        $event = $this->Event->fetchSimpleEvent(
            $user,
            $id,
            ['fields' => ['Event.id']]
        );
        if (empty($event)) {
            throw new NotFoundException(__('Invalid event'));
        }
        $eventId = (int)$event['Event']['id'];

        $this->loadModel('MispAttribute');
        $rows = $this->MispAttribute->fetchAttributes($user, [
            'conditions' => [
                'Attribute.event_id' => $eventId,
                'Attribute.type' => 'attachment',
                'Attribute.deleted' => 0,
            ],
            'fields' => [
                'Attribute.id', 'Attribute.uuid', 'Attribute.type',
                'Attribute.category', 'Attribute.value', 'Attribute.comment',
                'Attribute.timestamp', 'Attribute.distribution',
                'Attribute.object_id',
            ],
            'flatten' => true,
        ]);
        $attributes = array_values(array_filter(
            array_column($rows, 'Attribute'),
            [$this->MispAttribute, 'isImage']
        ));
        usort($attributes, function ($a, $b) {
            return (int)$a['id'] - (int)$b['id'];
        });

        $objectIds = array_values(array_unique(array_filter(array_map(
            function ($attribute) {
                return (int)$attribute['object_id'];
            },
            $attributes
        ))));
        $objects = [];
        if (!empty($objectIds)) {
            $objects = $this->MispAttribute->Object->find('all', [
                'recursive' => -1,
                'conditions' => ['Object.id' => $objectIds],
                'fields' => ['Object.id', 'Object.name', 'Object.distribution'],
            ]);
            $objects = array_column(
                array_column($objects, 'Object'),
                null,
                'id'
            );
        }

        $baseurl = $this->baseurl;
        $pictures = [];
        foreach ($attributes as $attribute) {
            $attributeId = (int)$attribute['id'];
            $object = $objects[$attribute['object_id']] ?? null;
            $pictures[] = [
                'id' => $attributeId,
                'filename' => $attribute['value'],
                'comment' => $attribute['comment'],
                'category' => $attribute['category'],
                'distribution' => (int)($object === null
                    ? $attribute['distribution']
                    : $object['distribution']),
                'timestamp' => (int)$attribute['timestamp'],
                'object' => $object === null ? null : [
                    'id' => (int)$object['id'],
                    'name' => $object['name'],
                ],
                'src' => $baseurl . '/attributes/viewPicture/' . $attributeId,
                'thumb' => $baseurl . '/attributes/viewPicture/'
                    . $attributeId . '/webp',
                'download' => $baseurl . '/attributes/download/' . $attributeId,
                'attributeUrl' => sprintf(
                    '%s/events/view/%d/focus:%s',
                    $baseurl,
                    $eventId,
                    $attribute['uuid']
                ),
            ];
        }

        return $this->RestResponse->viewData($pictures, 'json');
    }

    /**
     * Returns an event-level warninglist hit summary over the
     * attributes the user can see: a hit on a hidden attribute
     * tells what kind of value it holds.
     *
     * Response format:
     * {
     *   "false_positive": {"<id>": "<warninglist name>", …},
     *   "known":          {"<id>": "<warninglist name>", …}
     * }
     *
     * @param int|string $id Event ID or UUID
     */
    public function viewWarninglistHits($id = null)
    {
        $user = $this->Auth->user();
        $event = $this->Event->fetchSimpleEvent(
            $user,
            $id,
            ['fields' => ['Event.id', 'Event.org_id']]
        );
        if (empty($event)) {
            throw new NotFoundException(__('Invalid event'));
        }
        $eventId = $event['Event']['id'];

        $this->loadModel('Warninglist');
        $attributes = $this->Event->Attribute->find('all', [
            'conditions' => array_merge([
                'Attribute.event_id' => $eventId,
                'Attribute.deleted' => 0,
            ], $this->Event->Attribute->buildConditionsInEvent($user, $event['Event']['org_id'])),
            'fields' => [
                'Attribute.value',
                'Attribute.type',
                'Attribute.to_ids',
            ],
            'recursive' => -1,
        ]);

        // Flatten from CakePHP nested format to simple
        // arrays that attachWarninglistToAttributes expects
        $flat = [];
        foreach ($attributes as $a) {
            $flat[] = $a['Attribute'];
        }

        $eventWarnings = $this->Warninglist
            ->attachWarninglistToAttributes($flat);

        if ($this->_isRest()) {
            return $this->RestResponse->viewData(
                $eventWarnings,
                'json'
            );
        }
        $this->set('warninglistHits', $eventWarnings);
        $this->set('event', $event);
        $this->layout = false;
    }

    /**
     * Event-level sightings summary (positive / false-positive
     * counts) for the Overmind side-panel card.
     *
     * @param int|string $id Event ID or UUID
     */
    public function viewEventSightings($id = null)
    {
        $user = $this->Auth->user();
        $event = $this->Event->fetchSimpleEvent(
            $user,
            $id,
            ['fields' => ['Event.id']]
        );
        if (empty($event)) {
            throw new NotFoundException(__('Invalid event'));
        }

        $this->loadModel('Sighting');
        $stats = $this->Sighting->eventsStatistic(
            [$event],
            $user
        );

        $data     = $stats['data']['all'] ?? [];
        $counts   = [];
        $own      = 0;
        $orgName  = $user['Organisation']['name'];
        foreach (['sighting', 'false-positive', 'expiration'] as $type) {
            $counts[$type] = (int)($data[$type]['count'] ?? 0);
            $own += (int)($data[$type]['orgs'][$orgName]['count'] ?? 0);
        }
        $positive = $counts['sighting'];
        $negative = $counts['false-positive'];

        if ($this->_isRest()) {
            return $this->RestResponse->viewData(
                ['positive' => $positive,
                 'negative' => $negative,
                 'expiration' => $counts['expiration'],
                 'own' => $own],
                'json'
            );
        }
        $this->set('positive', $positive);
        $this->set('negative', $negative);
        $this->set('expiration', $counts['expiration']);
        $this->set('own', $own);
        $this->set('event', $event);
        $this->layout = false;
    }

    /**
     * Event-to-event correlation overview. Returns the list
     * of related events (via shared attribute values) with
     * metadata and a count of unique correlating values per
     * related event.
     *
     * @param int|string $id Event ID or UUID
     */
    public function viewRelatedEvents($id = null)
    {
        $user = $this->Auth->user();
        $event = $this->Event->fetchSimpleEvent(
            $user,
            $id,
            ['fields' => ['Event.id']]
        );
        if (empty($event)) {
            throw new NotFoundException(__('Invalid event'));
        }
        $eventId = $event['Event']['id'];
        $this->layout = false;

        $sgids = $this->Event->SharingGroup->authorizedIds(
            $user
        );
        $relatedEventIds = $this->Event->Attribute
            ->Correlation->getRelatedEventIds(
                $user, $eventId, $sgids, true
            );
        if (empty($relatedEventIds)) {
            if ($this->_isRest()) {
                return $this->RestResponse->viewData(
                    ['RelatedEvent' => []],
                    'json'
                );
            }
            $this->set('relatedEvents', []);
            $this->set('correlationCounts', []);
            $this->set('event', $event);
            return;
        }

        // Fetch event metadata for related events
        $conditions = $this->Event->createEventConditions($user);
        $conditions['Event.id'] = $relatedEventIds;
        $relatedEvents = $this->Event->find('all', [
            'conditions' => $conditions,
            'recursive' => -1,
            'order' => 'Event.date DESC',
            'fields' => [
                'Event.id', 'Event.date',
                'Event.threat_level_id', 'Event.info',
                'Event.published', 'Event.uuid',
                'Event.analysis', 'Event.timestamp',
                'Event.distribution', 'Event.org_id',
                'Event.orgc_id',
            ],
            'contain' => [
                'Org' => ['fields' => ['id', 'name', 'uuid']],
                'Orgc' => [
                    'fields' => ['id', 'name', 'uuid'],
                ],
            ],
        ]);

        // Nest Org/Orgc inside Event key
        foreach ($relatedEvents as $k => $re) {
            if (isset($re['Org'])) {
                $relatedEvents[$k]['Event']['Org'] = $re['Org'];
                unset($relatedEvents[$k]['Org']);
            }
            if (isset($re['Orgc'])) {
                $relatedEvents[$k]['Event']['Orgc'] =
                    $re['Orgc'];
                unset($relatedEvents[$k]['Orgc']);
            }
        }

        // Build per-related-event correlation count
        // using the attribute-level correlation data
        $relatedAttributes = $this->Event
            ->getRelatedAttributes($user, $eventId);
        $correlationCounts = [];
        if (!empty($relatedAttributes)) {
            // A row carries the other attribute's own spelling: count each
            // shared value group once, however many spellings show it
            $spellings = [];
            foreach ($relatedAttributes as $attrCorrelations) {
                foreach ($attrCorrelations as $corr) {
                    $spellings[(string)$corr['value']] = true;
                }
            }
            $groups = $this->Event->Attribute->loadAttributeValue()
                ->resolveCi(array_map('strval', array_keys($spellings)));
            foreach ($relatedAttributes as $attrCorrelations) {
                foreach ($attrCorrelations as $corr) {
                    $ids = $groups[(string)$corr['value']] ?? [];
                    $group = empty($ids) ? 'text:' . $corr['value'] : min($ids);
                    $correlationCounts[$corr['id']][$group] = true;
                }
            }
        }
        foreach ($correlationCounts as $reId => $values) {
            $correlationCounts[$reId] = count($values);
        }

        foreach ($relatedEvents as $k => $re) {
            $reId = $re['Event']['id'];
            $count = $correlationCounts[$reId] ?? 0;
            if ($count === 0) {
                unset($relatedEvents[$k]);
                continue;
            }
            $relatedEvents[$k]['Event']['correlation_count'] = $count;
        }
        $relatedEvents = array_values($relatedEvents);

        if ($this->_isRest()) {
            return $this->RestResponse->viewData(
                ['RelatedEvent' => $relatedEvents],
                'json'
            );
        }
        $this->set('relatedEvents', $relatedEvents);
        $this->set('correlationCounts', $correlationCounts);
        $this->set('event', $event);
    }

    /**
     * @param int $id
     * @param string $info
     * @param string $date
     */
    private function __startPivoting($id, $info, $date)
    {
        $initialPivot = [
            'id' => $id,
            'info' => $info,
            'date' => $date,
            'depth' => 0,
            'height' => 0,
            'children' => [],
            'deletable' => true,
        ];
        $this->Session->write('pivot_thread', $initialPivot);
    }

    /**
     * @param int $id
     * @param string $info
     * @param string $date
     * @param int $fromEvent
     */
    private function __continuePivoting($id, $info, $date, $fromEvent)
    {
        $pivot = $this->Session->read('pivot_thread');
        if (!is_array($pivot)) {
            $this->__startPivoting($id, $info, $date);
            return;
        }

        $newPivot = [
            'id' => $id,
            'info' => $info,
            'date' => $date,
            'depth' => null,
            'children' => [],
            'deletable' => true,
        ];
        if (!$this->__checkForPivot($pivot, $id)) {
            $pivot = $this->__insertPivot($pivot, $fromEvent, $newPivot, 0);
        }
        $this->Session->write('pivot_thread', $pivot);
    }

    /**
     * @param array $pivot
     * @param int $oldId
     * @param array $newPivot
     * @param int $depth
     * @return array
     */
    private function __insertPivot(array $pivot, $oldId, array $newPivot, $depth)
    {
        $depth++;
        if ($pivot['id'] == $oldId) {
            $newPivot['depth'] = $depth;
            $pivot['children'][] = $newPivot;
            return $pivot;
        }
        if (!empty($pivot['children'])) {
            foreach ($pivot['children'] as $k => $v) {
                $pivot['children'][$k] = $this->__insertPivot($v, $oldId, $newPivot, $depth);
            }
        }
        return $pivot;
    }

    /**
     * @param array $pivot
     * @param int $id
     * @return bool
     */
    private function __checkForPivot(array $pivot, $id)
    {
        if ($id == $pivot['id']) {
            return true;
        }
        foreach ($pivot['children'] as $k => $v) {
            if ($this->__checkForPivot($v, $id)) {
                return true;
            }
        }
        return false;
    }

    private function __arrangePivotVertical(&$pivot)
    {
        if (empty($pivot)) {
            return null;
        }
        $max = count($pivot['children']) - 1;
        if ($max < 0) {
            $max = 0;
        }
        $temp = 0;
        $pivot['children'] = array_values($pivot['children']);
        foreach ($pivot['children'] as $k => $v) {
            $pivot['children'][$k]['height'] = ($temp+$k)*50;
            $temp += $this->__arrangePivotVertical($pivot['children'][$k]);
            if ($k == $max) {
                $temp = $pivot['children'][$k]['height'] / 50;
            }
        }
        return $temp;
    }

    public function removePivot($id, $eventId, $self = false)
    {
        $pivot = $this->Session->read('pivot_thread');
        if ($pivot['id'] == $id) {
            $pivot = null;
            $this->Session->write('pivot_thread', null);
            $this->redirect(array('controller' => 'events', 'action' => 'view', $eventId));
        } else {
            $pivot = $this->__doRemove($pivot, $id);
        }
        $this->Session->write('pivot_thread', $pivot);
        $pivot = $this->__arrangePivotVertical($pivot);
        $this->redirect(array('controller' => 'events', 'action' => 'view', $eventId, true, $eventId));
    }

    /**
     * @param array $event
     * @param string $searchFor
     * @param string|false $filterColumnsOverwrite
     */
    private function __applyQueryString(&$event, $searchFor, $filterColumnsOverwrite = false)
    {
        // filtering on specific columns is specified
        if ($filterColumnsOverwrite !== false) {
            $filterValue = array_map('trim', explode(",", $filterColumnsOverwrite));
        } else {
            $filterColumnsOverwrite = Configure::read('MISP.event_view_filter_fields') ?: 'id,uuid,value,comment,type,category,Tag.name';
            $filterValue = array_map('trim', explode(",", $filterColumnsOverwrite));
            $validFilters = ['id', 'uuid', 'value', 'comment', 'type', 'category', 'Tag.name'];
            foreach ($filterValue as $k => $v) {
                if (!in_array($v, $validFilters, true)) {
                    unset($filterValue[$k]);
                }
            }
        }

        $searchParts = explode('|', mb_strtolower($searchFor));

        // search in all attributes
        $foundAttributes = [];
        foreach ($event['Attribute'] as $attribute) {
            if ($this->__valueInFieldAttribute($attribute, $filterValue, $searchParts)) {
                $foundAttributes[] = $attribute;
            }
        }
        $event['Attribute'] = $foundAttributes;

        // search in all proposals
        $foundProposals = [];
        foreach ($event['ShadowAttribute'] as $proposals) {
            if ($this->__valueInFieldAttribute($proposals, $filterValue, $searchParts)) {
                $foundProposals[] = $proposals;
            }
        }
        $event['ShadowAttribute'] = $foundProposals;

        // search for all attributes in object
        foreach ($event['Object'] as $k => $object) {
            if ($this->__valueInFieldAttribute($object, ['id', 'uuid', 'name', 'comment'], $searchParts)) {
                continue;
            }
            $foundAttributes = [];
            foreach ($object['Attribute'] as $attribute) {
                if ($this->__valueInFieldAttribute($attribute, $filterValue, $searchParts)) {
                    $foundAttributes[] = $attribute;
                }
            }
            if (empty($foundAttributes)) {
                unset($event['Object'][$k]); // remove object if contains no attributes
            } else {
                $event['Object'][$k]['Attribute'] = $foundAttributes;
            }
        }
        $event['Object'] = array_values($event['Object']);
    }

    /**
     * Search for a value on an attribute level for a specific field.
     *
     * @param array $attribute An attribute
     * @param array $fields List of keys in attribute to search in
     * @param array $searchParts Values to search (OR)
     * @return bool Returns true on match
     */
    private function __valueInFieldAttribute($attribute, $fields, $searchParts)
    {
        foreach ($fields as $field) {
            if ($field === 'Tag.name') {
                if (empty($attribute['AttributeTag'])) {
                    continue;
                }
                foreach ($attribute['AttributeTag'] as $fieldValue) {
                    $fieldValue = mb_strtolower($fieldValue['Tag']['name']);
                    foreach ($searchParts as $s) {
                        if (strpos($fieldValue, $s) !== false) {
                            return true;
                        }
                    }
                }
            } else {
                if (!isset($attribute[$field])) {
                    continue;
                }
                $fieldValue = mb_strtolower($attribute[$field]);
                foreach ($searchParts as $s) {
                    if (strpos($fieldValue, $s) !== false) {
                        return true;
                    }
                }
            }
        }
        return false;
    }

    // look in the parameters if we are doing advanced filtering or not
    private function __checkIfAdvancedFiltering($filters)
    {
        $advancedFilteringActive = array_diff_key($filters, array('sort'=>0, 'direction'=>0, 'focus'=>0, 'overrideLimit'=>0, 'filterColumnsOverwrite'=>0, 'attributeFilter'=>0, 'is_extended' => 0, 'page' => 0));

        if (count($advancedFilteringActive) > 0) {
            if (count(array_diff_key($advancedFilteringActive, array('deleted', 'includeRelatedTags', 'includeDecayScore'))) > 0) {
                $res =  true;
            } else if (
                (isset($advancedFilteringActive['deleted']) && $advancedFilteringActive['deleted'] == 2) ||
                (isset($advancedFilteringActive['includeRelatedTags']) && $advancedFilteringActive['includeRelatedTags'] == 1) ||
                (isset($advancedFilteringActive['includeDecayScore']) && $advancedFilteringActive['includeDecayScore'] == 1)
            ) {
                $res =  true;
            } else {
                $res =  false;
            }
        } else {
            $res = false;
        }

        unset($filters['sort']);
        unset($filters['direction']);
        $activeRules = array();
        foreach ($filters as $k => $v) {
            if (isset(self::DEFAULT_FILTERING_RULE[$k]) && self::DEFAULT_FILTERING_RULE[$k] != $v) {
                $activeRules[$k] = $v;
            }
        }
        return array('active' => $activeRules > 0 ? $res : false, 'activeRules' => $activeRules);
    }

    private function __doRemove(&$pivot, $id)
    {
        foreach ($pivot['children'] as $k => $v) {
            if ($v['id'] == $id) {
                unset($pivot['children'][$k]);
                return $pivot;
            } else {
                $pivot['children'][$k] = $this->__doRemove($pivot['children'][$k], $id);
            }
        }
        return $pivot;
    }

    private function __setDeletable(&$pivot, $id, $root=false)
    {
        if ($pivot['id'] == $id && !$root) {
            $pivot['deletable'] = false;
            return true;
        }
        if (!empty($pivot['children'])) {
            foreach ($pivot['children'] as $k => $v) {
                $containsCurrent = $this->__setDeletable($pivot['children'][$k], $id);
                if ($containsCurrent && !$root) {
                    $pivot['deletable'] = false;
                }
            }
        }
        return !$pivot['deletable'];
    }

    public function add()
    {
        $sgs = $this->Event->SharingGroup->fetchAllAuthorised($this->Auth->user(), 'name', 1);
        if ($this->request->is('post')) {
            if ($this->_isRest()) {
                if (empty($this->data)) {
                    throw new MethodNotAllowedException(__('No valid event data received.'));
                }
                // rearrange the response if the event came from an export
                if (isset($this->request->data['response'])) {
                    $this->request->data = $this->request->data['response'];
                }
                if (isset($this->request->data['request'])) {
                    $this->request->data = $this->request->data['request'];
                }
                if (!isset($this->request->data['Event'])) {
                    $this->request->data = array('Event' => $this->request->data);
                }

                // Distribution, reporter for the events pushed will be the owner of the authentication key
                $this->request->data['Event']['user_id'] = $this->Auth->user('id');
            }
            // Local users, site admins and internal sync need no signature, as on edit
            $fingerprint = true;
            if (
                !empty($this->request->data['Event']['protected']) &&
                $this->Auth->user('Role')['perm_sync'] &&
                !$this->Auth->user('Role')['perm_site_admin'] &&
                !$this->Auth->user('Role')['perm_sync_internal']
            ) {
                $pgp_signature = $this->request->header('x-pgp-signature');
                $exact_signature = $this->request->header('x-pgp-signature-v2');
                if (empty($pgp_signature) && empty($exact_signature)) {
                    throw new MethodNotAllowedException(__('Protected event failed signature validation as no key was provided.'));
                }
                $raw_data = $this->request->input();
                $fingerprint = $this->Event->CryptographicKey->validateProtectedEvent(
                    $raw_data,
                    $this->Auth->user(),
                    $pgp_signature,
                    $this->request->data,
                    $exact_signature
                );
                if (!$fingerprint) {
                    throw new MethodNotAllowedException(__('Protected event failed signature validation.'));
                }
            }
            if (!empty($this->data)) {
                if (!isset($this->request->data['Event']['distribution'])) {
                    $this->request->data['Event']['distribution'] = Configure::read('MISP.default_event_distribution') ?: 0;
                }
                if (!isset($this->request->data['Event']['analysis'])) {
                    $this->request->data['Event']['analysis'] = 0;
                }
                if (!isset($this->request->data['Event']['threat_level_id'])) {
                    $this->request->data['Event']['threat_level_id'] = Configure::read('MISP.default_event_threat_level') ?: 4;
                }
                if (!isset($this->request->data['Event']['date'])) {
                    $this->request->data['Event']['date'] = date('Y-m-d');
                }
                // If the distribution is set to sharing group, check if the id provided is really visible to the user, if not throw an error.
                if ($this->request->data['Event']['distribution'] == 4) {
                    $canSGBeUsed = $this->Event->SharingGroup->checkIfCanBeUsed($this->Auth->user(), $this->_isRest(), $this->request->data, 'Event');
                    if ($canSGBeUsed !== true) {
                        throw new MethodNotAllowedException($canSGBeUsed);
                    }
                } else {
                    // If the distribution is set to something "traditional", set the SG id to 0.
                    $this->request->data['Event']['sharing_group_id'] = 0;
                }
                // If we are not sync users / site admins, we only allow events to be created for our own org
                // Set the orgc ID as our own orgc ID and unset both the 2.4 and 2.3 style creator orgs
                if ($this->_isRest() && !$this->userRole['perm_sync']) {
                    $this->request->data['Event']['orgc_id'] = $this->Auth->user('org_id');
                    if (isset($this->request->data['Event']['Orgc'])) {
                        unset($this->request->data['Event']['Orgc']);
                    }
                    if (isset($this->request->data['Event']['orgc'])) {
                        unset($this->request->data['Event']['orgc']);
                    }
                }
                $validationErrors = array();
                $created_id = 0;
                $add = $this->Event->_add($this->request->data, $this->_isRest(), $this->Auth->user(), '', null, false, null, $created_id, $validationErrors, $fingerprint);
                if ($add === true) {
                    if ($this->_isRest()) {
                        // REST users want to see the newly created event
                        $metadata = $this->request->param('named.metadata');
                        $results = $this->Event->fetchEvent($this->Auth->user(), ['eventid' => $created_id, 'metadata' => $metadata]);
                        $event = $results[0];
                        if (!empty($validationErrors)) {
                            $event['errors'] = $validationErrors;
                        }
                        return $this->__restResponse($event);
                    } else {
                        // redirect to the view of the newly created event
                        $this->Flash->success(__('The event has been saved'));
                        $this->redirect(array('action' => 'view', $this->Event->getID()));
                    }
                } else {
                    if ($this->_isRest()) { // TODO return error if REST
                        if (is_numeric($add)) {
                            $this->response->header('Location', $this->baseurl . '/events/' . $add);
                            $this->response->send();
                            throw new NotFoundException(__('Event already exists, if you would like to edit it, use the url in the location header.'));
                        }

                        if ($add === 'blocked') {
                            throw new ForbiddenException(__('Event blocked by organisation blocklist.'));
                        } else if ($add === 'Blocked by blocklist') {
                            throw new ForbiddenException(__('Event blocked by event blocklist.'));
                        } else if ($add === 'Blocked by event block rules') {
                            throw new ForbiddenException(__('Blocked by event block rules.'));
                        }

                        // # TODO i18n?
                        return $this->RestResponse->saveFailResponse('Events', 'add', false, $validationErrors, $this->response->type());
                    } else {
                        if ($add === 'blocked') {
                            $this->Flash->error(__('A blocklist entry is blocking you from creating any events. Please contact the administration team of this instance') . (Configure::read('MISP.contact') ? ' at ' . Configure::read('MISP.contact') : '') . '.');
                        } else if ($this->theme === "Overmind") {
                            $this->Flash->error($this->__saveFailMessage($validationErrors));
                            $this->redirect(array('action' => 'index'));
                        } else {
                            $this->Flash->error(__('The event could not be saved. Please, try again.'), 'default', array(), 'error');
                        }
                    }
                }
            }
        } elseif ($this->_isRest()) {
            return $this->RestResponse->describe('Events', 'add', false, $this->response->type());
        }

        $this->request->data['Event']['date'] = date('Y-m-d');
        if (isset($this->request->data['Event']['distribution'])) {
            $initialDistribution = $this->request->data['Event']['distribution'];
        } else {
            $initialDistribution = 3;
            if (Configure::read('MISP.default_event_distribution') != null) {
                $initialDistribution = Configure::read('MISP.default_event_distribution');
            }
        }
        $this->set('initialDistribution', $initialDistribution);

        // combobox for distribution
        $distributions = array_keys($this->Event->distributionDescriptions);
        $distributions = $this->_arrayToValuesIndexArray($distributions);
        $this->set('distributions', $distributions);
        // tooltip for distribution
        $fieldDesc = array();
        $distributionLevels = $this->Event->distributionLevels;
        if (empty($sgs)) {
            unset($distributionLevels[4]);
        }
        $this->set('distributionLevels', $distributionLevels);
        foreach ($distributionLevels as $key => $value) {
            $fieldDesc['distribution'][$key] = $this->Event->distributionDescriptions[$key]['formdesc'];
        }

        // combobox for risks
        $threat_levels = array_column($this->Event->ThreatLevel->find('all'), 'ThreatLevel');
        $this->set('threatLevels', array_column($threat_levels, 'name', 'id'));
        $fieldDesc['threat_level_id'] = array_column($threat_levels, 'description', 'id');

        // combobox for analysis
        $this->set('sharingGroups', $sgs);
        // tooltip for analysis
        $analysisLevels = $this->Event->analysisLevels;
        $this->set('analysisLevels', $analysisLevels);
        foreach ($analysisLevels as $key => $value) {
            $fieldDesc['analysis'][$key] = $this->Event->analysisDescriptions[$key]['formdesc'];
        }

        if ($this->theme === "Overmind" && $this->request->is('ajax')) {
            $this->layout = false;
        } else {
            if (Configure::read('MISP.unpublishedprivate')) {
                $this->Flash->info(__('The event created will be visible only to your organisation until it is published.'));
            } else {
                $this->Flash->info(__('The event created will be visible to the organisations having an account on this platform, but not synchronised to other MISP instances until it is published.'));
            }
        }
        $this->set('fieldDesc', $fieldDesc);
        if (isset($this->params['named']['extends'])) {
            $this->set('extends_uuid', $this->params['named']['extends']);
        }
    }

    // Overmind-only combined import modal. Renders three accordion forms
    public function importEvent()
    {
        $sgs = $this->Event->SharingGroup->fetchAllAuthorised($this->Auth->user(), 'name', 1);
        $initialDistribution = 0;
        if (Configure::read('MISP.default_event_distribution') != null) {
            $initialDistribution = Configure::read('MISP.default_event_distribution');
        }
        $this->set('initialDistribution', $initialDistribution);

        $distributionLevels = $this->Event->distributionLevels;
        if (empty($sgs)) {
            unset($distributionLevels[4]);
        }
        $this->set('distributionLevels', $distributionLevels);
        $this->set('sharingGroups', $sgs);

        // STIX conversion options (shared by the 1.x and 2.x accordions).
        $this->set('forceContextualDataOptions', [
            0 => __("Conversion library's decision"),
            1 => __('As contextual MISP data'),
        ]);
        $this->set('forceContextualDataDescriptions', [
            0 => __('Let the conversion library decide if the STIX objects should be converted as Galaxy Cluster or MISP Object.'),
            1 => __('STIX objects that could either be converted as Galaxy Cluster or MISP Object depending on the context will be converted here anyway as Galaxy Cluster (and also as MISP object if applicable).'),
        ]);
        $this->set('galaxiesOptions', [
            0 => __('As MISP standard format'),
            1 => __('As tag names'),
        ]);
        $this->set('galaxiesOptionsDescriptions', [
            0 => __('Galaxies and Clusters are passed as MISP standard format. New generic Galaxies and Clusters are created when there is no match with existing ones.'),
            1 => __('Galaxies are passed as tags and there is only a simple search with existing galaxy tag names.'),
        ]);
        $this->set('debugOptions', [
            0 => __('Standard debugging'),
            1 => __('Advanced debugging'),
        ]);

        if ($this->request->is('ajax')) {
            $this->layout = false;
        }
    }

    public function add_misp_export()
    {
        if ($this->request->is('post')) {
            $results = array();
            $fingerprint = null;
            if (!empty($this->request->data)) {
                if (empty($this->request->data['Event'])) {
                    $this->request->data = array('Event' => $this->request->data);
                }
                if (!empty($this->request->data['Event']['filecontent'])) {
                    $data = $this->request->data['Event']['filecontent'];
                    $isXml = $data[0] === '<';
                } elseif (isset($this->request->data['Event']['submittedfile'])) {
                    $file = $this->request->data['Event']['submittedfile'];
                    if ($file['error'] === UPLOAD_ERR_NO_FILE) {
                        $this->Flash->error(__('No file was uploaded.'));
                        $this->redirect(['controller' => 'events', 'action' => $this->theme === 'Overmind' ? 'index' : 'add_misp_export']);
                    }

                    $ext = strtolower(pathinfo($file['name'], PATHINFO_EXTENSION));
                    if (!is_uploaded_file($file['tmp_name']) || !($file['size'] > 0)) {
                        $message = __('Something went wrong with the file upload.');
                        $this->Flash->error($message);
                        throw new MethodNotAllowedException($message);
                    }
                    if (($ext !== 'xml' && $ext !== 'json')) {
                        $log = ClassRegistry::init('Log');
                        $log->createLogEntry($this->Auth->user(), 'file_upload', 'Event', 0, 'MISP export file upload failed', 'File details: ' . json_encode($file));
                        $this->Flash->error(__('You may only upload MISP XML or MISP JSON files.'));
                        throw new MethodNotAllowedException(__('File upload failed or file does not have the expected extension (.xml / .json).'));
                    }

                    $isXml = $ext === 'xml';
                    $matches = null;
                    $tmp_name = $file['tmp_name'];
                    if (preg_match_all('/[\w\/\-\.]*/', $tmp_name, $matches) && file_exists($file['tmp_name'])) {
                        $data = FileAccessTool::readFromFile($matches[0][0], $file['size']);
                    } else {
                        throw new NotFoundException(__('Invalid file.'));
                    }
                    if (!empty($this->request->data['Event']['signature'])) {
                        $signature = $this->request->data['Event']['signature'];
                        $this->loadModel('CryptographicKey');
                        $fingerprint = $this->CryptographicKey->validateString(
                            $data,
                            $signature,
                            $this->Auth->user(),
                            $isXml
                        );
                        if (empty($fingerprint)) {
                            $this->Flash->error(__('The signature could not be validated.'));
                            $this->redirect(['controller' => 'events', 'action' => $this->theme === 'Overmind' ? 'index' : 'add_misp_export']);
                        }
                    }
                } else {
                    throw new MethodNotAllowedException(__('No file uploaded.'));
                }

                $takeOwnership = Configure::read('MISP.take_ownership_xml_import')
                    && (isset($this->request->data['Event']['takeownership']) && $this->request->data['Event']['takeownership'] == 1);
                $allowLockOverride = Configure::read('MISP.allow_users_override_locked_field_when_importing_events') && (isset($this->request->data['Event']['allow_lock_override']) && $this->request->data['Event']['allow_lock_override'] == 1);

                $publish = $this->request->data['Event']['publish'] ?? false;
                try {
                    $results = $this->Event->addMISPExportFile($this->Auth->user(), $data, $isXml, $takeOwnership, $publish, $allowLockOverride, $fingerprint);
                } catch (Exception $e) {
                    $this->log("Exception during processing MISP file import: {$e->getMessage()}");
                    $this->Flash->error(__('Could not process MISP export file. %s', $e->getMessage()));
                    $this->redirect(['controller' => 'events', 'action' => $this->theme === 'Overmind' ? 'index' : 'add_misp_export']);
                }
            }
            $this->set('results', $results);
            if ($this->theme === 'Overmind') {
                $created = [];
                $existing = 0;
                $failed = 0;
                foreach ($results as $result) {
                    if ($result['result'] === true) {
                        $created[] = $result['id'];
                    } elseif (is_numeric($result['result'])) {
                        $existing++;
                    } else {
                        $failed++;
                    }
                }
                if (count($created) === 1 && $existing === 0 && $failed === 0) {
                    $this->Flash->success(__('The event has been imported.'));
                    $this->redirect(['action' => 'view', $created[0]]);
                }
                $summary = [];
                if (!empty($created)) {
                    $summary[] = __('%s imported', count($created));
                }
                if ($existing) {
                    $summary[] = __('%s already existing', $existing);
                }
                if ($failed) {
                    $summary[] = __('%s failed', $failed);
                }
                $message = empty($summary)
                    ? __('No event was imported.')
                    : __('MISP export import finished: %s.', implode(', ', $summary));
                if ($failed || empty($summary)) {
                    $this->Flash->error($message);
                } else {
                    $this->Flash->success($message);
                }
                $this->redirect(['action' => 'index']);
            }
            $this->render('add_misp_export_result');
        }
        $this->set('title_for_layout', __('Import from MISP Export File'));
    }

    public function upload_stix($stix_version = '1', $publish = false, $force_contextual_data = true, $galaxies_as_tags = false, $debug = false)
    {
        $sgs = $this->Event->SharingGroup->fetchAllAuthorised($this->Auth->user(), 'name', 1);
        $initialDistribution = 0;
        if (Configure::read('MISP.default_event_distribution') != null) {
            $initialDistribution = Configure::read('MISP.default_event_distribution');
        }
        $distributionLevels = $this->Event->distributionLevels;
        if ($this->request->is('post')) {
            if ($this->_isRest()) {
                if (isset($this->params['named']['publish'])) {
                    $publish = $this->params['named']['publish'];
                }
                if (isset($this->params['named']['distribution'])) {
                    $distribution = intval($this->params['named']['distribution']);
                    if (!array_key_exists($distribution, $distributionLevels)) {
                        throw new BadRequestException(__('Wrong distribution level'));
                    }
                } else {
                    $distribution = $initialDistribution;
                }
                $sharingGroupId = null;
                if ($distribution == 4) {
                    if (!isset($this->params['named']['sharing_group_id'])) {
                        throw new BadRequestException(__('The sharing group id is needed when the distribution is set to 4 ("Sharing group").'));
                    }
                    $sharingGroupId = intval($this->params['named']['sharing_group_id']);
                    if (!array_key_exists($sharingGroupId, $sgs)) {
                        throw new BadRequestException(__('Please select a valid sharing group id.'));
                    }
                }
                if (isset($this->params['named']['force_contextual_data'])) {
                    $force_contextual_data = $this->params['named']['force_contextual_data'];
                }
                $clusterDistribution = $initialDistribution;
                $clusterSharingGroupId = null;
                if (isset($this->params['named']['galaxies_as_tags'])) {
                    $galaxies_as_tags = $this->params['named']['galaxies_as_tags'];
                }
                // Cluster settings apply when galaxies are not imported as
                // tags, so they are read whether or not galaxies_as_tags is set
                if (isset($this->params['named']['cluster_distribution'])) {
                    $clusterDistribution = intval($this->params['named']['cluster_distribution']);
                    if (!array_key_exists($clusterDistribution, $distributionLevels)) {
                        throw new BadRequestException(__('Wrong cluster distribution level'));
                    }
                    if ($clusterDistribution == 4) {
                        if (!isset($this->params['named']['cluster_sharing_group_id'])) {
                            throw new BadRequestException(__('The cluster sharing group id is needed when the cluster distribution is set to 4 ("Sharing group").'));
                        }
                        $clusterSharingGroupId = intval($this->params['named']['cluster_sharing_group_id']);
                        if (!array_key_exists($clusterSharingGroupId, $sgs)) {
                            throw new BadRequestException(__('Please select a valid cluster sharing group id.'));
                        }
                    }
                }
                if (isset($this->params['named']['debugging'])) {
                    $debug = $this->params['named']['debugging'];
                }
                $filePath = FileAccessTool::writeToTempFile($this->request->input());
                $result = $this->Event->upload_stix(
                    $this->Auth->user(),
                    $filePath,
                    $stix_version,
                    'uploaded_stix_file.' . ($stix_version == '1' ? 'xml' : 'json'),
                    $publish,
                    $distribution,
                    $sharingGroupId,
                    $force_contextual_data,
                    $galaxies_as_tags,
                    $clusterDistribution,
                    $clusterSharingGroupId,
                    $debug
                );
                if (is_numeric($result)) {
                    $event = $this->Event->fetchEvent($this->Auth->user(), array('eventid' => $result));
                    if (!empty($event)) {
                        return $this->RestResponse->viewData($event[0], 'json');
                    } else {
                        return $this->RestResponse->saveFailResponse('Events', 'upload_stix', false, 'Could not read saved event.', $this->response->type());
                    }
                } else {
                    return $this->RestResponse->saveFailResponse('Events', 'upload_stix', false, $result, $this->response->type());
                }
            } else { // not REST request
                $originalFile = !empty($this->data['Event']['original_file']) ? $this->data['Event']['stix']['name'] : '';
                if (isset($this->data['Event']['stix']) && $this->data['Event']['stix']['size'] > 0 && is_uploaded_file($this->data['Event']['stix']['tmp_name'])) {
                    $filePath = FileAccessTool::createTempFile();
                    if (!move_uploaded_file($this->data['Event']['stix']['tmp_name'], $filePath)) {
                        throw new Exception("Could not move uploaded STIX file.");
                    }
                    if (isset($this->data['Event']['debug'])) {
                        $debug = $this->data['Event']['debug'];
                    }
                    $result = $this->Event->upload_stix(
                        $this->Auth->user(),
                        $filePath,
                        $stix_version,
                        $originalFile,
                        $this->data['Event']['publish'],
                        $this->data['Event']['distribution'],
                        $this->data['Event']['sharing_group_id'] ?? null,
                        $this->data['Event']['force_contextual_data'] ?? true,
                        $this->data['Event']['galaxies_handling'] ?? false,
                        $this->data['Event']['cluster_distribution'] ?? 0,
                        $this->data['Event']['cluster_sharing_group_id'] ?? null,
                        $debug
                    );
                    if (is_numeric($result)) {
                        $this->Flash->success(__('STIX document imported.'));
                        $this->redirect(array('action' => 'view', $result));
                    } else {
                        $this->Flash->error(__('Could not import STIX document: %s', $result));
                    }
                } else {
                    $maxUploadSize = intval(ini_get('post_max_size'));
                    if (intval(ini_get('upload_max_filesize')) < $maxUploadSize) {
                        $maxUploadSize = intval(ini_get('upload_max_filesize'));
                    }
                    $this->Flash->error(__('File upload failed. Make sure that you select a STIX file to be uploaded and that the file doesn\'t exceed the maximum file size of %s MB.', $maxUploadSize));
                }
            }
            // Send the user back to the index (the standalone STIX form is replaced by
            // the import modal) with the flash error already set above.
            if ($this->theme === 'Overmind' && !$this->_isRest()) {
                $this->redirect(array('action' => 'index'));
            }
        }
        $this->set('stix_version', $stix_version == 2 ? '2.x JSON' : '1.x XML');
        $this->set('initialDistribution', $initialDistribution);
        $distributions = array_keys($this->Event->distributionDescriptions);
        $distributions = $this->_arrayToValuesIndexArray($distributions);
        $this->set('distributions', $distributions);
        $fieldDesc = array();
        if (empty($sgs)) {
            unset($distributionLevels[4]);
        }
        $this->set('distributionLevels', $distributionLevels);
        foreach ($distributionLevels as $key => $value) {
            $fieldDesc['distribution'][$key] = $this->Event->distributionDescriptions[$key]['formdesc'];
        }

        $debugOptions = [
            0 => __('Standard debugging'),
            1 => __('Advanced debugging'),
        ];
        $debugDescriptions = [
            0 => __('The critical errors are logged in the usual log file.'),
            1 => __('All the errors and warnings are logged in the usual log file.'),
        ];
        $forceContextualDataOptions = [
            0 => __("Conversion library's decision"),
            1 => __('As contextual MISP data')
        ];
        $forceContextualDataDescriptions = [
            0 => __('Let the conversion library decide if the STIX objects should be converted as Galaxy Cluster or MISP Object.'),
            1 => __('STIX objects that could either be converted as Galaxy Cluster or MISP Object depending on the context will be converted here anyway as Galaxy Cluster (and also as MISP object if applicable).')
        ];
        $galaxiesOptions = [
            0 => __('As MISP standard format'),
            1 => __('As tag names'),
        ];
        $galaxiesOptionsDescriptions = [
            0 => __('Galaxies and Clusters are passed as MISP standard format. New generic Galaxies and Clusters are created when there is no match with existing ones.'),
            1 => __('Galaxies are passed as tags and there is only a simple search with existing galaxy tag names.'),
        ];

        $this->set('debugOptions', $debugOptions);
        foreach ($debugOptions as $key => $value) {
            $fieldDesc['debug'][$key] = $debugDescriptions[$key];
        }
        $this->set('forceContextualDataOptions', $forceContextualDataOptions);
        foreach ($forceContextualDataOptions as $key => $value) {
            $fieldDesc['force_contextual_data'][$key] = $forceContextualDataDescriptions[$key];
        }
        $this->set('galaxiesOptions', $galaxiesOptions);
        foreach ($galaxiesOptions as $key => $value) {
            $fieldDesc['galaxies_handling'][$key] = $galaxiesOptionsDescriptions[$key];
        }
        $this->set('sharingGroups', $sgs);
        $this->set('fieldDesc', $fieldDesc);
    }

    public function merge($target_id=null, $source_id=null)
    {
        if ($this->request->is('post')) {
            if (empty($this->request->data['Event'])) {
                $this->request->data = ['Event' => $this->request->data];
            }
        }
        $extractedParams = array('target_id', 'source_id');
        foreach ($extractedParams as $param) {
            if (empty(${$param})) {
                if (!empty($this->request->data['Event'][$param])) {
                    ${$param} = $this->request->data['Event'][$param];
                } else {
                    if ($param === 'target_id' || $this->request->is('post')) {
                        throw new InvalidArgumentException(__('This action requires a target_id for GET requests and both a target_id and a source_id for POST requests.'));
                    }
                }
            }
        }
        $target_event = $this->Event->fetchSimpleEvent($this->Auth->user(), $target_id, ['contain' => ['Orgc']]);
        if (empty($target_event)) {
            throw new NotFoundException(__('Invalid target event.'));
        }
       if (!$this->__canModifyEvent($target_event)) {
            throw new ForbiddenException(__('You do not have permission to do that.'));
        }
        if ($this->request->is('post')) {
            $source_id = $this->Toolbox->findIdByUuid($this->Event, $source_id);
            $source_event = $this->Event->fetchEvent(
                $this->Auth->user(),
                [
                    'eventid' => $source_id,
                    'includeAllTags' => 1,
                    'includeAttachments' => 1
                ]
            );
            if (empty($source_event)) {
                throw new NotFoundException(__('Invalid source event.'));
            }
            $recovered_uuids = [];
            foreach ($source_event[0]['Attribute'] as &$attribute) {
                unset($attribute['id']);
                $originalUUID = $attribute['uuid'];
                $attribute['uuid'] = CakeText::uuid();
                $recovered_uuids[$originalUUID] = $attribute['uuid'];
                unset($attribute['ShadowAttribute']);
                $attribute['Tag'] = [];
                foreach ($attribute['AttributeTag'] as $aT) {
                    $attribute['Tag'][] = $aT['Tag'];
                    $aT['Tag']['local'] = $aT['local'];
                }
                unset($attribute['AttributeTag']);
            }
            foreach ($source_event[0]['Object'] as &$object) {
                unset($object['id']);
                $originalUUID = $object['uuid'];
                $object['uuid'] = CakeText::uuid();
                $recovered_uuids[$originalUUID] = $object['uuid'];
                foreach ($object['Attribute'] as &$attribute) {
                    unset($attribute['id']);
                    $originalUUID = $attribute['uuid'];
                    $attribute['uuid'] = CakeText::uuid();
                    $recovered_uuids[$originalUUID] = $attribute['uuid'];
                    unset($attribute['ShadowAttribute']);
                    $attribute['Tag'] = [];
                    foreach ($attribute['AttributeTag'] as $aT) {
                        $attribute['Tag'][] = $aT['Tag'];
                        $aT['Tag']['local'] = $aT['local'];
                    }
                    unset($attribute['AttributeTag']);
                }
            }
            foreach ($source_event[0]['Object'] as &$object) {
                foreach ($object['ObjectReference'] as &$reference) {
                    if (isset($recovered_uuids[$object['uuid']])) {
                        $reference['object_uuid'] = $recovered_uuids[$object['uuid']];
                    }
                    if (isset($recovered_uuids[$reference['referenced_uuid']])) {
                        $reference['referenced_uuid'] = $recovered_uuids[$reference['referenced_uuid']];
                    }
                }
            }
            foreach ($source_event[0]['EventReport'] as &$report) {
                unset($report['id'], $report['event_id']);
                $report['uuid'] = CakeText::uuid();
            }
            $results = [
                'results' => [
                    'Object' => $source_event[0]['Object'],
                    'Attribute' => $source_event[0]['Attribute'],
                    'EventReport' => $source_event[0]['EventReport']
                ]
            ];
            if ($this->_isRest()) {
                $this->loadModel('Log');
                $save_results = ['attributes' => 0, 'objects' => 0, 'eventReports' => 0];
                foreach ($results['results']['Attribute'] as $attribute) {
                    $this->Event->Attribute->captureAttribute($attribute, $target_id, $this->Auth->user());
                }
                foreach ($results['results']['Object'] as $object) {
                    $this->Event->Object->captureObject($object, $target_id, $this->Auth->user());
                }
                foreach ($results['results']['EventReport'] as $report) {
                    $this->Event->EventReport->captureReport($this->Auth->user(), $report, $target_id);
                }
                $event = $this->Event->fetchEvent(
                    $this->Auth->user(),
                    [
                        'eventid' => $target_id
                    ]
                );
                return $this->RestResponse->viewData($event, $this->response->type());
            }
            $event = $this->Event->handleMispFormatFromModuleResult($results);
            $event['Event'] = $target_event['Event'];
            $distributions = $this->Event->Attribute->distributionLevels;
            $sgs = $this->Event->SharingGroup->fetchAllAuthorised($this->Auth->user(), 'name', 1);
            if (empty($sgs)) {
                unset($distributions[4]);
            }
            $this->set('distributions', $distributions);
            $this->set('sgs', $sgs);
            $this->set('event', $event);
            $this->set('title_for_layout', __('Event merge results'));
            $this->set('title', __('Event merge results'));
            $this->set('importComment', 'Merged from event ' . $source_id);
            $this->render('resolved_misp_format');
        } else {
            $this->set('target_event', $target_event);
            $this->set('title_for_layout', __('Merge data from event'));
        }
    }

    public function populate($id, $regenerateUUIDs=false)
    {
        if ($this->request->is('get') && $this->_isRest()) {
            return $this->RestResponse->describe('Events', 'populate', false, $this->response->type());
        }
        $event = $this->Event->fetchSimpleEvent($this->Auth->user(), $id, ['contain' => ['Orgc']]);
        if (!$event) {
            throw new NotFoundException(__('Invalid event'));
        }
        $id = $event['Event']['id']; // change possible event UUID with real ID
        // check if private and user not authorised to edit
        if (!$this->__canModifyEvent($event) && !($this->userRole['perm_sync'] && $this->_isRest())) {
            $message = __('You are not authorised to do that.');
            if ($this->_isRest()) {
                throw new ForbiddenException($message);
            } else {
                $this->Flash->error($message);
                $this->redirect(array('controller' => 'events', 'action' => 'index'));
            }
        }
        $this->Event->assertNotProtectedFromSyncUser($this->Auth->user(), $event);
        if ($this->request->is('post') || $this->request->is('put')) {
            if (isset($this->request->data['Event'])) {
                $regenerateUUIDs = $this->request->data['Event']['regenerate_uuids'] ?? false;
                $this->request->data = $this->request->data['Event'];
            }
            if (isset($this->request->data['json'])) {
                if ($this->_isRest()) {
                    $this->request->data = $this->_jsonDecode($this->request->data['json']);
                } else {
                    // UI: surface malformed JSON as a flash on the event view
                    // instead of the raw HttpException error page.
                    try {
                        $this->request->data = $this->_jsonDecode($this->request->data['json']);
                    } catch (Exception $e) {
                        $this->Flash->error(__('Invalid JSON input. Please provide a correctly formatted MISP JSON document.'));
                        $this->redirect(array('action' => 'view', $id));
                    }
                }
            }
            if (isset($this->request->data['Event'])) {
                $this->request->data = $this->request->data['Event'];
            }
            $eventToSave = $event;
            $capturedObjects = ['Attribute', 'Object', 'Tag', 'Galaxy', 'EventReport', 'Note', 'Opinion', 'Relationship',];
            foreach ($capturedObjects as $objectType) {
                if (!empty($this->request->data[$objectType])) {
                    if (!empty($regenerateUUIDs)) {
                        foreach ($this->request->data[$objectType] as $i => $obj) {
                            unset($this->request->data[$objectType][$i]['id']);
                            unset($this->request->data[$objectType][$i]['uuid']);
                            if ($objectType === 'Object' && !empty($this->request->data[$objectType][$i]['Attribute'])) {
                                foreach ($this->request->data[$objectType][$i]['Attribute'] as $j => $attr) {
                                    unset($this->request->data[$objectType][$i]['Attribute'][$j]['id']);
                                    unset($this->request->data[$objectType][$i]['Attribute'][$j]['uuid']);
                                }
                            }
                        }
                    }
                    $eventToSave['Event'][$objectType] = $this->request->data[$objectType];
                }
            }
            $eventToSave['Event']['published'] = 0;
            $eventToSave['Event']['timestamp'] = time();
            $result = $this->Event->_edit($eventToSave, $this->Auth->user(), $id);
            if ($this->_isRest()) {
                if ($result === true) {
                    // REST users want to see the newly created event
                    $metadata = $this->request->param('named.metadata');
                    $results = $this->Event->fetchEvent($this->Auth->user(), ['eventid' => $id, 'metadata' => $metadata]);
                    $event = $results[0];
                    return $this->__restResponse($event);
                } else {
                    $message = 'Error';
                    if ($this->_isRest()) {
                        if (isset($result['error'])) {
                            $errors = $result['error'];
                        } else {
                            $errors = $result;
                        }
                        return $this->RestResponse->saveFailResponse('Events', 'populate', $id, $errors, $this->response->type());
                    } else {
                        $this->set(array('message' => $message,'_serialize' => array('message')));  // $this->Event->validationErrors
                        $this->render('populate');
                    }
                    return false;
                }
            }
            if ($result) {
                $this->Flash->success(__('The event has been saved'));
                $this->redirect(array('action' => 'view', $id));
            } else {
                $this->Flash->error(__('The event could not be saved. Please, try again.'));
            }
        }
        $this->set('event', $event);
    }

    /**
     * Renders the "Populate from…" modal (Overmind theme): a single accordion
     * gathering every import method, each section posting to its own legacy
     * action. Only supplies the data the inline forms need (templates list and
     * enabled import modules); the actual processing stays in the existing
     * per-import actions (populate, freeTextImport, …).
     */
    public function populateFrom($id)
    {
        $event = $this->Event->fetchSimpleEvent($this->Auth->user(), $id, ['contain' => ['Orgc']]);
        if (!$event) {
            throw new NotFoundException(__('Invalid event'));
        }
        $id = $event['Event']['id']; // resolve possible event UUID to real ID
        if (!$this->__canModifyEvent($event)) {
            throw new ForbiddenException(__('You are not authorised to do that.'));
        }
        if ($this->request->is('ajax')) {
            $this->layout = false;
        }
        $this->loadModel('Module');
        $modules = $this->Module->getEnabledModules($this->Auth->user(), false, 'Import');
        $importModules = is_array($modules) && !empty($modules['modules']) ? $modules['modules'] : [];
        $this->set('event', $event);
        $this->set('id', $id);
        $this->set('importModules', $importModules);
        $this->set('configTypes', Module::CONFIG_TYPES);
        $this->set('openModule', $this->request->query('module'));
    }

    public function edit($id = null)
    {
        if ($this->request->is('get') && $this->_isRest()) {
            return $this->RestResponse->describe('Events', 'edit', false, $this->response->type());
        }
        $event = $this->Event->fetchSimpleEvent($this->Auth->user(), $id, ['contain' => ['Orgc', 'CryptographicKey']]);
        if (!$event) {
            throw new NotFoundException(__('Invalid event'));
        }
        $id = $event['Event']['id']; // change possible event UUID with real ID
        // check if private and user not authorised to edit
        if (!$this->__canModifyEvent($event) && !($this->userRole['perm_sync'] && $this->_isRest())) {
            $message = __('You are not authorised to do that.');
            if ($this->_isRest()) {
                throw new ForbiddenException($message);
            } else {
                $this->Flash->error($message);
                $this->redirect(array('controller' => 'events', 'action' => 'index'));
            }
        }
        if (
            !empty($event['Event']['protected']) &&
            $this->Auth->user('Role')['perm_sync'] &&
            !$this->Auth->user('Role')['perm_site_admin'] &&
            !$this->Auth->user('Role')['perm_sync_internal']
        ) {
            $pgp_signature = $this->request->header('x-pgp-signature');
            $exact_signature = $this->request->header('x-pgp-signature-v2');
            if (empty($pgp_signature) && empty($exact_signature)) {
                throw new MethodNotAllowedException(__('Protected event failed signature validation as no key was provided.'));
            }
            $raw_data = $this->request->input();
            if (
                !$this->Event->CryptographicKey->validateProtectedEvent(
                    $raw_data,
                    $this->Auth->user(),
                    $pgp_signature,
                    $event,
                    $exact_signature
                )
            ) {
                throw new MethodNotAllowedException(__('Protected event failed signature validation.'));
            }
        }
        if (!$this->_isRest()) {
            $this->Event->insertLock($this->Auth->user(), $id);
        }
        if ($this->request->is('post') || $this->request->is('put')) {
            $this->Event->set($event);
            if ($this->_isRest()) {
                if (isset($this->request->data['response'])) {
                    $this->request->data = $this->Event->updateXMLArray($this->request->data, true);
                } else {
                    $this->request->data = $this->Event->updateXMLArray($this->request->data, false);
                }
                // Workaround for different structure in XML/array than what CakePHP expects
                if (isset($this->request->data['response'])) {
                    $this->request->data = $this->request->data['response'];
                }
                if (!isset($this->request->data['Event'])) {
                    $this->request->data = array('Event' => $this->request->data);
                }
                if ($this->__bodyNamesAnotherEvent($this->request->data, $event)) {
                    throw new BadRequestException(__('The event UUID in the request does not match the event being edited.'));
                }
                $fast_update = $this->request->param('named.fast_update');
                if (!empty($this->request->data['Event']['fast_update'])) {
                    $fast_update = (bool)$this->request->data['Event']['fast_update'];
                }
                if ($fast_update) {
                    $this->Event->fast_update = true;
                    $this->Event->Attribute->fast_update = true;
                }
                $result = $this->Event->_edit($this->request->data, $this->Auth->user(), $id, null, null, false);
                if ($result === true) {
                    // REST users want to see the newly created event
                    $metadata = $this->request->param('named.metadata');
                    $results = $this->Event->fetchEvent($this->Auth->user(), ['eventid' => $id, 'metadata' => $metadata]);
                    $event = $results[0];
                    return $this->__restResponse($event);
                } else {
                    $message = 'Error';
                    if ($this->_isRest()) {
                        if (isset($result['error'])) {
                            $errors = $result['error'];
                        } else {
                            $errors = $result;
                        }
                        return $this->RestResponse->saveFailResponse('Events', 'edit', $id, $errors, $this->response->type());
                    } else {
                        $this->set(array('message' => $message,'_serialize' => array('message')));  // $this->Event->validationErrors
                        $this->render('edit');
                    }
                    return false;
                }
            }
            // say what fields are to be updated
            $fieldList = array('date', 'threat_level_id', 'analysis', 'info', 'published', 'distribution', 'timestamp', 'sharing_group_id', 'extends_uuid');

            // If the distribution is set to a sharing group, validate that the user is actually allowed
            // to use the chosen SG. The REST path enforces this via Event::_edit(), but the non-REST save
            // below writes sharing_group_id straight from the submitted form, so without this guard an
            // editor could tamper with the form to pick a sharing group they have no access to (leaking
            // its name on the event index). Keeping the event's existing SG unchanged stays allowed.
            if (isset($this->request->data['Event']['distribution']) && $this->request->data['Event']['distribution'] == 4) {
                if (($this->request->data['Event']['sharing_group_id'] ?? 0) != $event['Event']['sharing_group_id']) {
                    $canSGBeUsed = $this->Event->SharingGroup->checkIfCanBeUsed($this->Auth->user(), $this->_isRest(), $this->request->data, 'Event');
                    if ($canSGBeUsed !== true) {
                        throw new MethodNotAllowedException($canSGBeUsed);
                    }
                }
            } else if (isset($this->request->data['Event']['distribution'])) {
                // A non-sharing-group distribution must not carry a sharing group id.
                $this->request->data['Event']['sharing_group_id'] = 0;
            } else if (
                !empty($this->request->data['Event']['sharing_group_id']) &&
                $this->request->data['Event']['sharing_group_id'] != $event['Event']['sharing_group_id']
            ) {
                // No distribution submitted at all, so the event keeps its stored one - and
                // an event already at distribution 4 will persist this id. Gating solely on
                // the submitted distribution let a form omit that field and skip the check.
                $canSGBeUsed = $this->Event->SharingGroup->checkIfCanBeUsed($this->Auth->user(), $this->_isRest(), $this->request->data, 'Event');
                if ($canSGBeUsed !== true) {
                    throw new MethodNotAllowedException($canSGBeUsed);
                }
            }

            // always force the org, but do not force it for admins
            if (!$this->_isSiteAdmin()) {
                // set the same org as existed before
                $this->request->data['Event']['org_id'] = $event['Event']['org_id'];
            }
            // we probably also want to remove the published flag
            $this->request->data['Event']['published'] = 0;
            $this->request->data['Event']['timestamp'] = time();
            if ($this->Event->save($this->request->data, true, $fieldList)) {
                $this->Flash->success(__('The event has been saved'));
                $this->redirect(array('action' => 'view', $id));
            } else if ($this->theme === "Overmind") {
                $this->Flash->error($this->__saveFailMessage($this->Event->validationErrors));
            } else {
                $this->Flash->error(__('The event could not be saved. Please, try again.'));
            }
        } else {
            $this->request->data = $event;
        }

        // combobox for distribution
        $distributions = array_keys($this->Event->distributionDescriptions);
        $distributions = $this->_arrayToValuesIndexArray($distributions);
        $this->set('distributions', $distributions);

        // even if the SG is not local, we still want the option to select the currently assigned SG
        $sgs = $this->Event->SharingGroup->fetchAllAuthorised($this->Auth->user(), 'name', 1);
        $this->set('sharingGroups', $sgs);

        // tooltip for distribution
        $fieldDesc = array();
        $distributionLevels = $this->Event->distributionLevels;
        if (empty($sgs)) {
            unset($distributionLevels[4]);
        }
        $this->set('distributionLevels', $distributionLevels);
        foreach ($distributionLevels as $key => $value) {
            $fieldDesc['distribution'][$key] = $this->Event->distributionDescriptions[$key]['formdesc'];
        }

        // combobox for risks
        $threat_levels = $this->Event->ThreatLevel->find('all');
        $this->set('threatLevels', Set::combine($threat_levels, '{n}.ThreatLevel.id', '{n}.ThreatLevel.name'));
        $fieldDesc['threat_level_id'] = Set::combine($threat_levels, '{n}.ThreatLevel.id', '{n}.ThreatLevel.description');

        // combobox for analysis
        $this->set('sharingGroups', $sgs);
        // tooltip for analysis
        $analysisLevels = $this->Event->analysisLevels;
        foreach ($analysisLevels as $key => $value) {
            $fieldDesc['analysis'][$key] = $this->Event->analysisDescriptions[$key]['formdesc'];
        }
        $this->set('analysisLevels', $analysisLevels);
        $this->set('fieldDesc', $fieldDesc);
        $this->set('eventDescriptions', $this->Event->fieldDescriptions);
        $this->set('event', $event);
        if ($this->theme === "Overmind" && $this->request->is('ajax')) {
            $this->layout = false;
        }
        $this->render('add');
    }

    /**
     * Event::_edit() saves the row named by the body's uuid whenever one is set, not the id it is given.
     * @param array $data Request data as ['Event' => [...]]
     * @param array $event The event the request was authorised for
     * @return bool
     */
    private function __bodyNamesAnotherEvent(array $data, array $event)
    {
        if (!isset($data['Event']['uuid'])) {
            return false;
        }
        $uuid = $data['Event']['uuid'];
        return !is_string($uuid) || strtolower($uuid) !== strtolower($event['Event']['uuid']);
    }

    private function __saveFailMessage($validationErrors)
    {
        $reasons = [];
        array_walk_recursive($validationErrors, function ($message) use (&$reasons) {
            if (is_string($message)) {
                $reasons[] = $message;
            }
        });
        $reasons = array_unique($reasons);
        if (empty($reasons)) {
            return __('The event could not be saved. Please, try again.');
        }
        return __('The event could not be saved: %s', implode(' ', $reasons));
    }

    public function delete($id = null)
    {
        if ($this->request->is(['post', 'put', 'delete'])) {
            if (isset($this->request->data['id'])) {
                $this->request->data = array('Event' => $this->request->data);
            }
            if (!isset($id) && isset($this->request->data['Event']['id'])) {
                $idList = $this->request->data['Event']['id'];
                if (!is_array($idList)) {
                    if (is_numeric($idList) || Validation::uuid($idList)) {
                        $idList = array($idList);
                    } else {
                        $idList = $this->_jsonDecode($idList);
                    }
                }
                if (empty($idList)) {
                    throw new NotFoundException(__('Invalid input.'));
                }
            } else {
                $idList = array($id);
            }

            $fails = array();
            $successes = array();
            foreach ($idList as $eid) {
                $event = $this->Event->find('first', array(
                    'conditions' => Validation::uuid($eid) ? ['Event.uuid' => $eid] : ['Event.id' => $eid],
                    'recursive' => -1,
                ));
                if (empty($event)) {
                    $fails[] = $eid; // event not found
                    continue;
                }
                if (!$this->__canModifyEvent($event)) {
                    $fails[] = $eid; // user don't have permission to delete this event
                    continue;
                }
                $this->Event->insertLock($this->Auth->user(), $event['Event']['id']);
                if ($this->Event->quickDelete($event)) {
                    $successes[] = $eid;
                } else {
                    $fails[] = $eid;
                }
            }
            if (count($idList) === 1) {
                $message = empty($successes) ?  __('Event was not deleted.') : __('Event deleted.');
            } else {
                $message = '';
                if (!empty($successes)) {
                    $message .= __n('%s event deleted.', '%s events deleted.', count($successes), count($successes));
                }
                if (!empty($fails)) {
                    $message .= count($fails) . ' event(s) could not be deleted due to insufficient privileges or the event not being found.';
                }
            }
            if ($this->_isRest()) {
                if (!empty($successes)) {
                    return $this->RestResponse->saveSuccessResponse('Events', 'delete', $id, $this->response->type(), $message);
                } else {
                    return $this->RestResponse->saveFailResponse('Events', 'delete', false, $message, $this->response->type());
                }
            } else {
                if (!empty($successes)) {
                    $this->Flash->success($message);
                } else {
                    $this->Flash->error($message);
                }
                $this->redirect(array('action' => 'index'));
            }
        } else {
            $eventList = is_numeric($id) ? [$id] : $this->_jsonDecode($id);
            $this->request->data['Event']['id'] = json_encode($eventList);
            $this->set('idArray', $eventList);
            $this->layout = false;
            $this->render('ajax/eventDeleteConfirmationForm');
        }
    }

    public function unpublish($id = null)
    {
        $id = $this->Toolbox->findIdByUuid($this->Event, $id);
        $this->Event->id = $id;
        $this->Event->recursive = -1;
        $event = $this->Event->read(null, $id);
        if (!$this->__canModifyEvent($this->Event->data)) {
            throw new ForbiddenException(__('You do not have the permission to do that.'));
        }
        $this->Event->insertLock($this->Auth->user(), $id);
        if ($this->request->is('post') || $this->request->is('put')) {
            $fieldList = array('published', 'id', 'info');
            $event['Event']['published'] = 0;
            $result = $this->Event->save($event, array('fieldList' => $fieldList));
            if ($result) {
                $message = __('Event unpublished.');
                $kafkaTopic = Configure::read('Plugin.Kafka_event_publish_notifications_topic');
                if (Configure::read('Plugin.Kafka_enable') && Configure::read('Plugin.Kafka_event_publish_notifications_enable') && !empty($kafkaTopic)) {
                    $kafkaPubTool = $this->Event->getKafkaPubTool();
                    $params = array('eventid' => $id);
                    if (Configure::read('Plugin.Kafka_include_attachments')) {
                        $params['includeAttachments'] = 1;
                    }
                    $pubEvent = $this->Event->fetchEvent($this->Auth->user(), $params);
                    if (!empty($pubEvent)) {
                        $kafkaPubTool->publishJson($kafkaTopic, $pubEvent[0], 'unpublish');
                    }
                }
                if ($this->_isRest()) {
                    return $this->RestResponse->saveSuccessResponse('events', 'unpublish', $id, false, $message);
                } else {
                    $this->Flash->success($message);
                    $this->redirect(array('action' => 'view', $id));
                }
            } else {
                throw new MethodNotAllowedException('Could not unpublish event.');
            }
        } else {
            $this->set('id', $id);
            $this->set('type', 'unpublish');
            $this->layout = false;
            $this->render('ajax/eventPublishConfirmationForm');
        }
    }

    public function publishSightings($id = null)
    {
        $event = $this->Event->fetchSimpleEvent($this->Auth->user(), $id);
        if (empty($event)) {
            throw new NotFoundException(__('Invalid event'));
        }
        if ($this->request->is('post') || $this->request->is('put')) {
            $result = $this->Event->publishSightingsRouter($event['Event']['id'],  $this->Auth->user());
            if (!Configure::read('MISP.background_jobs')) {
                if (!is_array($result)) {
                    // redirect to the view event page
                    $message = 'Sightings published';
                } else {
                    $lastResult = array_pop($result);
                    $resultString = (count($result) > 0) ? implode(', ', $result) . ' and ' . $lastResult : $lastResult;
                    $errors['failed_servers'] = $result;
                    $message = sprintf('Sightings published but not pushed to %s, re-try later. If the issue persists, make sure that the correct sync user credentials are used for the server link and that the sync user on the remote server has authentication privileges.', $resultString);
                }
            } else {
                // update the DB to set the published flag
                // for background jobs, this should be done already
                $fieldList = array('id', 'info', 'sighting_timestamp');
                $event['Event']['sighting_timestamp'] = time();
                $this->Event->save($event, array('fieldList' => $fieldList));
                $message = 'Job queued';
            }
            if ($this->_isRest()) {
                $this->set('name', 'Publish Sightings');
                $this->set('message', $message);
                if (!empty($errors)) {
                    $this->set('errors', $errors);
                }
                $this->set('url', $this->baseurl . '/events/publishSightings/' . $event['Event']['id']);
                $this->set('id', $event['Event']['id']);
                $this->set('_serialize', array('name', 'message', 'url', 'id', 'errors'));
            } else {
                $this->Flash->success($message);
                $this->redirect([
                    'action' => 'view',
                    $event['Event']['id']
                ]);
            }
        } else {
            $this->set('id', $id);
            $this->set('type', 'publishSightings');
            $this->render('ajax/eventPublishConfirmationForm');
        }
    }

    // Publishes the event without sending an alert email
    public function publish($id = null)
    {
        $event = $this->__prepareForPublish($id);

        // only allow form submit CSRF protection.
        if ($this->request->is('post') || $this->request->is('put')) {
            $errors = array();
            // Performs all the actions required to publish an event
            $result = $this->Event->publishRouter($event['Event']['id'], null, $this->Auth->user());
            if (!Configure::read('MISP.background_jobs')) {
                if (!is_array($result)) {
                    if ($result === true) {
                        $message = __('Event published without alerts');
                    } else {
                        $message = __('Event publishing failed due to a blocking module failing. The reason for the failure: %s', $result);
                        $errors['Module'] = 'Module failure.';
                    }
                } else {
                    $errors['failed_servers'] = $result;
                    $lastResult = array_pop($result);
                    $resultString = (count($result) > 0) ? implode(', ', $result) . ' and ' . $lastResult : $lastResult;
                    $message = __('Event published but not pushed to %s, re-try later. If the issue persists, make sure that the correct sync user credentials are used for the server link and that the sync user on the remote server has authentication privileges.', $resultString);
                }
            } else {
                $message = 'Job queued';
            }
            if ($this->_isRest()) {
                if (!empty($errors)) {
                    return $this->RestResponse->saveFailResponse('Events', 'publish', $event['Event']['id'], $errors);
                } else {
                    return $this->RestResponse->saveSuccessResponse('Events', 'publish', $event['Event']['id'], false, $message);
                }
            } else {
                if (!empty($errors)) {
                    $this->Flash->error($message);
                } else {
                    $this->Flash->success($message);
                }
                $this->redirect(array('action' => 'view',  $event['Event']['id']));
            }
        } else {
            $servers = $this->Event->listServerToPush($event);
            $this->set('id', $event['Event']['id']);
            $this->set('servers', $servers);
            $this->layout = false;
            $this->set('type', 'publish');
            $this->render('ajax/eventPublishConfirmationForm');
        }
    }

    // Send out an alert email to all the users that wanted to be notified.
    // Users with a GnuPG key will get the mail encrypted, other users will get the mail unencrypted
    public function alert($id = null)
    {
        $event = $this->__prepareForPublish($id);

        // only allow form submit CSRF protection
        if ($this->request->is('post') || $this->request->is('put')) {
            $errors = array();
            // send out the email
            $emailResult = $this->Event->sendAlertEmailRouter($event['Event']['id'], $this->Auth->user(), $event['Event']['publish_timestamp']);
            if (is_bool($emailResult) && $emailResult == true) {
                // Performs all the actions required to publish an event
                $result = $this->Event->publishRouter($event['Event']['id'], null, $this->Auth->user());
                if (!is_array($result)) {
                    // redirect to the view event page
                    if (Configure::read('MISP.background_jobs')) {
                        $message = 'Job queued.';
                    } else {
                        $message = 'Email sent to all participants.';
                    }
                } else {
                    $lastResult = array_pop($result);
                    $resultString = (count($result) > 0) ? implode(', ', $result) . ' and ' . $lastResult : $lastResult;
                    $errors['failed_servers'] = $result;
                    $message = __('Not published given no connection to %s but email sent to all participants.', $resultString);
                }

            } elseif (!is_bool($emailResult)) {
                // Performs all the actions required to publish an event
                $result = $this->Event->publishRouter($event['Event']['id'], null, $this->Auth->user());
                if (!is_array($result)) {
                    if ($result === true) {
                        $message = __('Published but no email sent given GnuPG is not configured.');
                        $errors['GnuPG'] = 'GnuPG not set up.';
                    } else {
                        $message = $result;
                        $errors['Module'] = 'Module failure.';
                    }
                    // redirect to the view event page
                } else {
                    $lastResult = array_pop($result);
                    $resultString = (count($result) > 0) ? implode(', ', $result) . ' and ' . $lastResult : $lastResult;
                    $errors['failed_servers'] = $result;
                    $errors['GnuPG'] = 'GnuPG not set up.';
                    $message = __('Not published given no connection to %s but no email sent given GnuPG is not configured.', $resultString);
                }
            } else {
                $message = 'Sending of email failed';
                $errors['email'] = 'The sending of emails failed.';
            }
            if ($this->_isRest()) {
                if (!empty($errors)) {
                    return $this->RestResponse->saveFailResponse('Events', 'alert', $event['Event']['id'], $errors);
                } else {
                    return $this->RestResponse->saveSuccessResponse('Events', 'alert', $event['Event']['id'], false, $message);
                }
            } else {
                if (isset($errors['failed_servers'])) {
                    $this->Flash->error($message);
                } else {
                    $this->Flash->success($message);
                }
                $this->redirect(array('action' => 'view',  $event['Event']['id']));
            }
        } else {
            $servers = $this->Event->listServerToPush($event);
            $this->set('id', $event['Event']['id']);
            $this->set('servers', $servers);
            $this->set('type', 'alert');
            $this->render('ajax/eventPublishConfirmationForm');
        }
    }

    /**
     * @param int|string $id Event ID or UUID
     * @return array
     */
    private function __prepareForPublish($id)
    {
        if (empty($id)) {
            throw new NotFoundException(__('Invalid event.'));
        }
        $event = $this->Event->find('first', [
            'conditions' => Validation::uuid($id) ? ['Event.uuid' => $id] : ['Event.id' => $id],
            'recursive' => -1,
            'fields' => ['id', 'info', 'publish_timestamp', 'orgc_id', 'user_id'],
        ]);
        if (empty($event)) {
            throw new NotFoundException(__('Invalid event.'));
        }
        if (!$this->__canPublishEvent($event)) {
            throw new MethodNotAllowedException(__('You do not have the permission to do that.'));
        }
        if (!$this->_isRest()) {
            $this->Event->insertLock($this->Auth->user(), $event['Event']['id']);

            if ($this->request->is('post') || $this->request->is('put')) {
                $publishable = $this->Event->checkIfPublishable($event['Event']['id']);
                if ($publishable !== true) {
                    $this->Flash->error(__('Could not publish event - no tag for required taxonomies missing: %s', implode(', ', $publishable)));
                    $this->redirect(array('action' => 'view',  $event['Event']['id']));
                }
            }
        }
        if (
            Configure::read('MISP.block_publishing_for_same_creator') &&
            $this->Auth->user()['id'] == $event['Event']['user_id']
        ) {
            $message = __('Could not publish the event, the publishing user cannot be the same as the event creator as per this instance\'s configuration.');
            if (!$this->_isRest()) {
                $this->Flash->error($message);
            }
            throw new MethodNotAllowedException($message);
        }

        return $event;
    }

    // Send out a contact email to the person who posted the event.
    // Users with a GnuPG key will get the mail encrypted, other users will get the mail unencrypted
    public function contact($id = null)
    {
        $event = $this->Event->fetchSimpleEvent($this->Auth->user(), $id, ['contain' => ['Orgc']]);
        if (empty($event)) {
            throw new NotFoundException(__('Invalid event'));
        }
        // User has filled in his contact form, send out the email.
        if ($this->request->is('post') || $this->request->is('put')) {
            if (!isset($this->request->data['Event'])) {
                $this->request->data = array('Event' => $this->request->data);
            }
            $message = $this->request->data['Event']['message'];
            $error = null;
            if (empty($message)) {
                $error = __('You must specify a message.');
            } elseif (!is_string($message) || !mb_check_encoding($message, 'UTF-8')) {
                $error = __('The message must be valid UTF-8 text.');
            }
            if ($error !== null) {
                if ($this->_isRest()) {
                    throw new MethodNotAllowedException($error);
                } else {
                    $this->Flash->error($error);
                    $this->redirect(array('action' => 'contact', $event['Event']['id']));
                }
            }

            $creator_only = false;
            if (isset($this->request->data['Event']['person'])) {
                // Cast: this reaches the background job as an argv element next
                // to the free-text message, and two adjacent caller-controlled
                // elements are all the console's path switches need.
                $creator_only = (bool)$this->request->data['Event']['person'];
            }
            $user = $this->Auth->user();
            $user = $this->Event->User->fillKeysToUser($user);

            $success = $this->Event->sendContactEmailRouter($event['Event']['id'], $message, $creator_only, $user);
            if ($success) {
                $return_message = __('Email sent to the reporter.');
                if ($this->_isRest()) {
                    return $this->RestResponse->saveSuccessResponse('Events', 'contact', $event['Event']['id'], $this->response->type(), $return_message);
                } else {
                    $this->Flash->success($return_message);
                    // redirect to the view event page
                    $this->redirect([
                        'action' => 'view',
                        $event['Event']['id']
                    ]);
                }
            } else {
                $return_message = __('Sending of email failed.');
                if ($this->_isRest()) {
                    return $this->RestResponse->saveFailResponse('Events', 'contact', $event['Event']['id'], $return_message, $this->response->type());
                } else {
                    $this->Flash->error($return_message, 'default', array(), 'error');
                    // redirect to the view event page
                    $this->redirect([
                        'action' => 'view',
                        $event['Event']['id']
                    ]);
                }
            }
        }
        $this->set('event', $event);
        $this->set('mayModify', $this->__canModifyEvent($event));
    }

    public function automation($legacy = false)
    {
        // Simply display a static view
        App::uses('BroExport', 'Export');
        $export = new BroExport();
        $temp = $export->mispTypes;
        $broTypes = array('all' => 'All types listed below.');
        foreach ($temp as $broType => $mispTypes) {
            foreach ($mispTypes as $mT) {
                $broTypes[$broType][] = $mT[0];
            }
            $broTypes[$broType] = implode(', ', $broTypes[$broType]);
        }
        $this->loadModel('Server');
        $this->set('command_line_functions', $this->Server->command_line_functions);
        $this->set('broTypes', $broTypes);
        // generate the list of Attribute types
        $this->loadModel('MispAttribute');
        $this->set('sigTypes', array_keys($this->MispAttribute->typeDefinitions));
        $rpzSettings = $this->Server->retrieveCurrentSettings('Plugin', 'RPZ_');
        $this->set('rpzSettings', $rpzSettings);
        $this->set('hashTypes', array_keys(MispAttribute::FILE_HASH_TYPES));
        if ($legacy) {
            $this->render('legacy_automation');
        }
    }

    public function queryDescribe()
    {
        if (!$this->_isRest()) {
            throw new MethodNotAllowedException(__('This action is only available via the API.'));
        }
        App::uses('ComplexEventQueryTool', 'Tools');
        $tool = new ComplexEventQueryTool($this->Event->Attribute, $this->Auth->user(), ComplexQueryTool::limitsFromConfig());
        return $this->RestResponse->viewData(
            $tool->discovery('events', '/events/restSearch', Event::REST_SEARCH_ORDER_FIELDS, 'Event'),
            'json'
        );
    }

    public function restSearchExport($id = null, $returnFormat = null)
    {
        if ($returnFormat === null) {
            $exportFormats = [
                'attack' => __('Attack matrix'),
                'attack-sightings' => __('Attack matrix by sightings'),
                'context' => __('Aggregated context data'),
                'context-markdown' => __('Aggregated context data as Markdown'),
                'xlsx' => __('XLSX (Excel)'),
                'csv' => __('CSV (NOT FOR EXCEL)'),
                'hashes' => __('Hashes'),
                'hosts' => __('Hosts file'),
                'json' => __('MISP JSON'),
                'netfilter' => __('Netfilter'),
                'opendata' => __('Open data'),
                'rpz' => __('RPZ'),
                'snort' => __('Snort rules'),
                'stix' => __('STIX 1 XML'),
                'stix2' => __('STIX 2'),
                'suricata' => __('Suricata rules'),
                'text' => __('Text file'),
                'xml' => __('MISP XML'),
                'yara' => __('YARA rules'),
                'yara-json' => __('YARA rules (JSON)'),
            ];

            $idList = is_numeric($id) ? [$id] : $this->_jsonDecode($id);
            if (empty($idList)) {
                throw new NotFoundException(__('Invalid input.'));
            }
            $this->set('idList', $idList);
            $this->set('exportFormats', $exportFormats);
            $this->layout = false;
            $this->render('ajax/eventRestSearchExportConfirmationForm');
        } else {
            $returnFormat = !isset($this->Event->validFormats[$returnFormat]) ? 'json' : $returnFormat;
            $idList = $id;
            if (!is_array($idList)) {
                if (is_numeric($idList) || Validation::uuid($idList)) {
                    $idList = array($idList);
                } else {
                    $idList = $this->_jsonDecode($idList);
                }
            }
            if (empty($idList)) {
                throw new NotFoundException(__('Invalid input.'));
            }
            $filters = [
                'eventid' => $idList,
                'published' => [true, false], // fetch published and unpublished events
            ];

            $elementCounter = 0;
            $renderView = false;
            $responseType = $this->Event->validFormats[$returnFormat][0];
            $final = $this->Event->restSearch($this->Auth->user(), $returnFormat, $filters, false, false, $elementCounter, $renderView);
            if ($renderView) {
                $final = JsonTool::decode($final->intoString());
                $this->set($final);
                $this->set('responseType', $responseType);
                $this->set('returnFormat', $returnFormat);
                $this->set('renderView', $renderView);
                $this->render('/Events/eventRestSearchExportResult');
            } else {
                $filename = $this->RestSearch->getFilename($filters, 'Event', $responseType);
                return $this->RestResponse->viewData($final, $responseType, false, true, $filename, [
                    'X-Result-Count' => $elementCounter,
                    'X-Export-Module-Used' => $returnFormat,
                    'X-Response-Format' => $responseType
                ]);
            }
        }
    }

    public function xml($key, $eventid = false, $withAttachment = false, $tags = false, $from = false, $to = false, $last = false)
    {
        $this->_legacyAPIRemap(array(
            'paramArray' => array(
                'key', 'eventid', 'withAttachment', 'tags', 'from', 'to', 'last'
            ),
            'request' => $this->request,
            'named_params' => $this->params['named'],
            'ordered_url_params' => func_get_args(),
            'injectedParams' => array(
                'returnFormat' => 'xml'
            )
        ));
        return $this->restSearch();
    }

    public function nids()
    {
        $this->_legacyAPIRemap(array(
            'paramArray' => array(
                'format', 'key', 'id', 'continue', 'tags', 'from', 'to', 'last',
                'type', 'enforceWarninglist', 'includeAllTags', 'eventid'
            ),
            'request' => $this->request,
            'named_params' => $this->params['named'],
            'ordered_url_params' => func_get_args()
        ));
        if (empty($this->_legacyParams['returnFormat'])) {
            $this->_legacyParams['returnFormat'] = 'suricata';
        }
        return $this->restSearch();
    }

    public function hids($type)
    {
        $typeMappings = array(
            'md5' => array('malware-sample', 'md5', 'filename|md5'),
            'sha1' => array('sha1', 'filename|sha1'),
            'sha256' => array('sha256', 'filename|sha256')
        );
        $ordered_url_params = func_get_args();
        unset($ordered_url_params[0]);
        $ordered_url_params = array_values($ordered_url_params);
        $this->scopeOverride = 'Attribute';
        $this->_legacyAPIRemap(array(
            'paramArray' => array(
                'key', 'id', 'withAttachment', 'tags', 'from', 'to', 'last'
            ),
            'request' => $this->request,
            'named_params' => $this->params['named'],
            'ordered_url_params' => $ordered_url_params,
            'injectedParams' => array(
                'returnFormat' => 'hashes',
                'type' => (isset($typeMappings[$type])) ? $typeMappings[$type] : $type
            )
        ));
        return $this->restSearch();
    }

    // DEPRECATED - use restSearch with "returnFormat":"csv"
    public function csv($key)
    {
        $this->_legacyAPIRemap(array(
            'paramArray' => array(
                'key', 'eventid', 'ignore', 'tags', 'category', 'type', 'includeContext',
                'from', 'to', 'last', 'headerless', 'enforceWarninglist', 'value', 'timestamp'
            ),
            'key' => $key,
            'request' => $this->request,
            'named_params' => $this->params['named'],
            'ordered_url_params' => func_get_args(),
            'injectedParams' => array(
                'returnFormat' => 'csv',
                'to_ids' => '1',
                'published' => '1'
            )
        ));
        return $this->restSearch();
    }

    public function proposalEventIndex()
    {
        if ($this->theme === 'Overmind' && !$this->_isRest()) {
            // The events index, over the events with proposals: for a site
            // admin all of them, for anyone else those of their organisation.
            $proposals = 'exists (select id from shadow_attributes where shadow_attributes.event_id = Event.id'
                . ' and shadow_attributes.deleted = FALSE'
                . ($this->_isSiteAdmin() ? '' : ' and shadow_attributes.event_org_id = ' . (int)$this->Auth->user('org_id'))
                . ')';
            $this->set('indexAction', 'proposalEventIndex');
            return $this->__eventIndex(['conditions' => $proposals, 'proposals' => true]);
        }
        $this->loadModel('ShadowAttribute');
        $conditions = array('ShadowAttribute.deleted' => 0);
        if (!$this->_isSiteAdmin()) {
            $conditions[] = array('ShadowAttribute.event_org_id' => $this->Auth->user('org_id'));
        }
        $result = $this->ShadowAttribute->find('column', [
            'fields' => ['event_id'],
            'conditions' => $conditions,
            'unique' => true,
        ]);
        $this->Event->recursive = -1;

        if (empty($result)) {
            $conditions = array('Event.id' => -1);
        } else {
            $conditions = array('Event.id' => $result);
        }
        $this->paginate = array(
            'fields' => array('Event.id', 'Event.org_id', 'Event.orgc_id', 'Event.publish_timestamp', 'Event.distribution', 'Event.info', 'Event.date', 'Event.published'),
            'conditions' => $conditions,
            'contain' => array(
                'User' => array(
                    'fields' => array(
                        'User.email'
                )),
                'ShadowAttribute'=> array(
                    'fields' => array(
                        'ShadowAttribute.id', 'ShadowAttribute.org_id', 'ShadowAttribute.event_id'
                    ),
                    'conditions' => array(
                        'ShadowAttribute.deleted' => 0
                    ),
                ),
            )
        );
        // if not admin or own org, check private as well..
        if (!$this->_isSiteAdmin()) {
            $conditions = $this->Event->createEventConditions($this->Auth->user());
            if ($this->userRole['perm_sync'] && $this->Auth->user('Server')['push_rules']) {
                $conditions['AND'][] = $this->Event->filterRulesToConditions($this->Auth->user('Server')['push_rules']);
            }
            $this->paginate['AND'][] = $conditions;
            $this->paginate = Set::merge($this->paginate, array('conditions' => $conditions));
        }
        $events = $this->paginate();
        $orgIds = array();
        foreach ($events as $k => $event) {
            $orgs = array();
            foreach ($event['ShadowAttribute'] as $sa) {
                if (!in_array($sa['org_id'], $orgs)) {
                    $orgs[] = $sa['org_id'];
                }
                if (!in_array($sa['org_id'], $orgIds)) {
                    $orgIds[] = $sa['org_id'];
                }
            }
            $events[$k]['orgArray'] = $orgs;
            $events[$k]['Event']['proposal_count'] = count($event['ShadowAttribute']);
        }
        $orgs = $this->Event->Orgc->find('list', array(
            'conditions' => array('Orgc.id' => $orgIds),
            'fields' => array('Orgc.id', 'Orgc.name')
        ));
        $this->set('orgs', $orgs);
        $this->set('events', $events);
        $this->set('eventDescriptions', $this->Event->fieldDescriptions);
        $this->set('analysisLevels', $this->Event->analysisLevels);
        $this->set('distributionLevels', $this->Event->distributionLevels);
    }

    public function addTag($id = false, $tag_id = false)
    {
        $rearrangeRules = array(
            'request' => false,
            'Event' => false,
            'tag_id' => 'tag',
            'event_id' => 'event',
            'id' => 'event'
        );
        $RearrangeTool = new RequestRearrangeTool();
        $this->request->data = $RearrangeTool->rearrangeArray($this->request->data, $rearrangeRules);
        if ($id === false) {
            $id = $this->request->data['event'];
        }
        $isBulk = $id === 'selected';
        $event = false;
        if (!$isBulk) {
            $event = $this->Event->fetchSimpleEvent($this->Auth->user(), $id);
            if (empty($event)) {
                return new CakeResponse(array('body'=> json_encode(array('saved' => false, 'errors' => 'Invalid event.')), 'status'=>200, 'type' => 'json'));
            }
            $id = $event['Event']['id'];
        }
        $local = !empty($this->params['named']['local']);
        if (!$this->request->is('post')) {
            $this->set('local', $local);
            $this->set('object_id', $id);
            $this->set('scope', 'Event');
            $this->layout = false;
            $this->autoRender = false;
            $this->render('/Events/add_tag');
        } else {
            if ($tag_id === false) {
                $tag_id = $this->request->data['tag'];
            }
            if (!$isBulk && !$this->__canModifyTag($event, $local)) {
                return new CakeResponse(array('body'=> json_encode(array('saved' => false, 'errors' => 'You don\'t have permission to do that.')), 'status'=>200, 'type' => 'json'));
            }
            if (!is_numeric($tag_id)) {
                if (preg_match('/^collection_[0-9]+$/i', $tag_id)) {
                    $tagChoice = explode('_', $tag_id)[1];
                    $this->loadModel('TagCollection');
                    $tagCollection = $this->TagCollection->fetchTagCollection($this->Auth->user(), array('conditions' => array('TagCollection.id' => $tagChoice)));
                    if (empty($tagCollection)) {
                        return new CakeResponse(array('body'=> json_encode(array('saved' => false, 'errors' => 'Invalid Tag Collection.')), 'status'=>200, 'type' => 'json'));
                    }
                    $tag_id_list = array();
                    foreach ($tagCollection[0]['TagCollectionTag'] as $tagCollectionTag) {
                        $tag_id_list[] = $tagCollectionTag['tag_id'];
                    }
                } else {
                    $tag_ids = json_decode($tag_id, true);
                    if (is_array($tag_ids) && !empty($tag_ids)) { // can decode json
                        $tag_id_list = array();
                        foreach ($tag_ids as $tag_id) {
                            if (!is_string($tag_id) && !is_int($tag_id)) {
                                return new CakeResponse(array('body'=> json_encode(array('saved' => false, 'errors' => 'Invalid Tag.')), 'status'=>200, 'type' => 'json'));
                            }
                            if (preg_match('/^collection_[0-9]+$/i', $tag_id)) {
                                $tagChoice = explode('_', $tag_id)[1];
                                $this->loadModel('TagCollection');
                                $tagCollection = $this->TagCollection->fetchTagCollection($this->Auth->user(), array('conditions' => array('TagCollection.id' => $tagChoice)));
                                if (empty($tagCollection)) {
                                    return new CakeResponse(array('body'=> json_encode(array('saved' => false, 'errors' => 'Invalid Tag Collection.')), 'status'=>200, 'type' => 'json'));
                                }
                                foreach ($tagCollection[0]['TagCollectionTag'] as $tagCollectionTag) {
                                    $tag_id_list[] = $tagCollectionTag['tag_id'];
                                }
                            } else {
                                $tag_id_list[] = $tag_id;
                            }
                        }
                    } else {
                        $tagId = $this->Event->EventTag->Tag->lookupTagIdForUser($this->Auth->user(), trim($tag_id));
                        if (empty($tagId)) {
                            return new CakeResponse(array('body'=> json_encode(array('saved' => false, 'errors' => 'Invalid Tag.')), 'status'=>200, 'type' => 'json'));
                        }
                        $tag_id = $tagId;
                    }
                }
            }
            $this->autoRender = false;
            $success = 0;
            $fails = [];
            if (empty($tag_id_list)) {
                $tag_id_list = array($tag_id);
            }

            if (empty($tag_id_list)) {
                return new CakeResponse(array('body' => json_encode(['saved' => false, 'errors' => __('Nothing to add.')]), 'status' => 200, 'type' => 'json'));
            }

            if ($isBulk) {
                $eventIdList = $this->request->data['event_ids'] ?? [];
                if (is_string($eventIdList)) {
                    $eventIdList = json_decode($eventIdList, true);
                }
                if (!is_array($eventIdList)) {
                    $eventIdList = [];
                }
                $eventIdList = array_values(array_unique($eventIdList));
                if (empty($eventIdList)) {
                    return new CakeResponse(array('body' => json_encode(['saved' => false, 'errors' => __('Nothing to add.')]), 'status' => 200, 'type' => 'json'));
                }
            } else {
                $eventIdList = [$id];
            }

            $this->loadModel('Taxonomy');
            $conditions = $this->Event->EventTag->Tag->createConditions($this->Auth->user());
            $conditions['Tag.id'] = $tag_id_list;
            $tags = $this->Event->EventTag->Tag->find('all', array(
                'conditions' => $conditions,
                'recursive' => -1,
                'fields' => array('Tag.id', 'Tag.name', 'Tag.local_only')
            ));
            $tags = array_column(array_column($tags, 'Tag'), null, 'id');
            if ($isBulk && !$local) {
                // A local_only tag under a global preference would yield surprising
                // mixed outcomes across the selection — reject the batch up front.
                foreach ($tags as $tag) {
                    if (!empty($tag['local_only'])) {
                        $message = __('Tag "%s" can only be attached as a local tag — use the local tagging action instead.', $tag['name']);
                        return new CakeResponse(array('body' => json_encode(['saved' => false, 'errors' => $message]), 'status' => 200, 'type' => 'json'));
                    }
                }
            }

            $log = ClassRegistry::init('Log');
            $attached = 0;
            $downgraded = 0;
            $skipped = 0;
            $failed = 0;
            $eventsTagged = 0;
            $eventsDowngraded = 0;
            foreach ($eventIdList as $eventId) {
                if ($isBulk) {
                    $event = false;
                    if (is_numeric($eventId)) {
                        $event = $this->Event->fetchSimpleEvent($this->Auth->user(), $eventId);
                    }
                    if (empty($event)) {
                        $failed += count($tag_id_list);
                        continue;
                    }
                    // The global/local choice is a preference: when the user cannot
                    // modify the event itself, a global attach is downgraded to a
                    // local one. Decided per event, server-side only — the named
                    // `local` param can force local but never grant global.
                    $effectiveLocal = $local || !$this->__canModifyEvent($event);
                    if (!$this->__canModifyTag($event, $effectiveLocal)) {
                        $failed += count($tag_id_list);
                        continue;
                    }
                } else {
                    $effectiveLocal = $local;
                }
                $eventId = $event['Event']['id'];
                $savedAny = false;
                $savedGlobal = false;
                foreach ($tag_id_list as $tag_id) {
                    if (!isset($tags[$tag_id])) {
                        if ($isBulk) {
                            $failed++;
                        } else {
                            $fails[$tag_id] = __('Tag not found.');
                        }
                        continue;
                    }
                    $tag = $tags[$tag_id];
                    $found = $this->Event->EventTag->hasAny([
                        'event_id' => $eventId,
                        'tag_id' => $tag_id
                    ]);
                    if ($found) {
                        if ($isBulk) {
                            $skipped++;
                        } else {
                            $fails[$tag_id] = __('Tag is already attached to this event.');
                        }
                        continue;
                    }
                    $tagsOnEvent = $this->Event->EventTag->find('column', array(
                        'conditions' => array(
                            'EventTag.event_id' => $eventId,
                            'EventTag.local' => $effectiveLocal
                        ),
                        'contain' => 'Tag',
                        'fields' => array('Tag.name'),
                        'recursive' => -1
                    ));
                    $exclusiveTestPassed = $this->Taxonomy->checkIfNewTagIsAllowedByTaxonomy($tag['name'], $tagsOnEvent);
                    if (!$exclusiveTestPassed) {
                        if ($isBulk) {
                            $failed++;
                        } else {
                            $fails[$tag_id] = __('Tag is not allowed due to taxonomy exclusivity settings');
                        }
                        continue;
                    }
                    if ($tag['local_only'] && !$effectiveLocal) {
                        if ($isBulk) {
                            $failed++;
                        } else {
                            $fails[$tag_id] = __('Invalid Tag. This tag can only be set as a local tag.');
                        }
                        continue;
                    }
                    $this->Event->EventTag->create();
                    if ($this->Event->EventTag->save(array('event_id' => $eventId, 'tag_id' => $tag_id, 'local' => $effectiveLocal))) {
                        $savedAny = true;
                        if (!$effectiveLocal) {
                            $savedGlobal = true;
                        }
                        if ($isBulk) {
                            if ($effectiveLocal && !$local) {
                                $downgraded++;
                            } else {
                                $attached++;
                            }
                        }
                        $log->createLogEntry(
                            $this->Auth->user(),
                            'tag',
                            'Event',
                            $eventId,
                            sprintf(
                                'Attached%s tag (%s) "%s" to event (%s)',
                                $effectiveLocal ? ' local' : '',
                                $tag_id,
                                $tag['name'],
                                $eventId
                            ),
                            sprintf(
                                'Event (%s) tagged as Tag (%s)%s',
                                $eventId,
                                $tag_id,
                                $effectiveLocal ? ' locally' : ''
                            )
                        );
                        ++$success;
                    } else {
                        if ($isBulk) {
                            $failed++;
                        } else {
                            $fails[$tag_id] = __('Tag could not be added.');
                        }
                    }
                }
                if ($savedGlobal) {
                    // unpublish once per event, only when an effectively-global tag landed
                    $this->Event->unpublishEvent($event);
                }
                if ($isBulk && $savedAny) {
                    $eventsTagged++;
                    if ($effectiveLocal && !$local) {
                        $eventsDowngraded++;
                    }
                }
            }

            if ($isBulk) {
                $message = __n('Tag(s) added to %s event', 'Tag(s) added to %s events', $eventsTagged, $eventsTagged);
                $details = [];
                if ($eventsDowngraded) {
                    $details[] = __('%s as local — no modify permission', $eventsDowngraded);
                }
                if ($skipped) {
                    $details[] = __n('%s duplicate skipped', '%s duplicates skipped', $skipped, $skipped);
                }
                if ($failed) {
                    $details[] = __n('%s failed', '%s failed', $failed, $failed);
                }
                if (!empty($details)) {
                    $message .= ' (' . implode(', ', $details) . ')';
                }
                $message .= '.';
                $counts = ['attached' => $attached, 'downgraded' => $downgraded, 'skipped' => $skipped, 'failed' => $failed];
                if ($success) {
                    $body = array_merge(['saved' => true, 'success' => $message, 'check_publish' => true], $counts);
                } else {
                    $body = array_merge(['saved' => false, 'errors' => $message], $counts);
                }
            } else if ($success && empty($fails)) {
                $body = ['saved' => true, 'success' => __n('Tag added.', 'Tags added.', $success), 'check_publish' => true];
            } else if ($success && !empty($fails)) {
                $message = __n('Tag added', '%s tags added', $success, $success);
                $message .= __(', but %s could not be added: %s', count($fails), implode(', ', $fails));
                $body = ['saved' => true, 'success' => $message, 'check_publish' => true];
            } else {
                $body = array('saved' => false, 'errors' => implode(', ', $fails));
            }
            return new CakeResponse(array('body' => json_encode($body), 'status' => 200, 'type' => 'json'));
        }
    }

    public function removeTag($id = false, $tag_id = false, $galaxy = false)
    {
        if (!$this->request->is('post')) {
            $event = $this->Event->fetchSimpleEvent($this->Auth->user(), $id);
            if (!$event) {
                throw new NotFoundException(__('Invalid event.'));
            }
            $eventTag = $this->Event->EventTag->find('first', array(
                'conditions' => array(
                    'event_id' => $event['Event']['id'],
                    'tag_id' => $tag_id,
                ),
                'contain' => ['Tag'],
                'recursive' => -1,
            ));
            if (!$eventTag) {
                throw new NotFoundException(__('Invalid tag.'));
            }

            $this->set('is_local', $eventTag['EventTag']['local']);
            $this->set('tag', $eventTag);
            $this->set('id', $event['Event']['id']);
            $this->set('tag_id', $tag_id);
            $this->set('model', 'Event');
            $this->set('model_name', $event['Event']['info']);
            $this->render('/Attributes/ajax/tagRemoveConfirmation');
        } else {
            $rearrangeRules = array(
                'request' => false,
                'Event' => false,
                'tag_id' => 'tag',
                'event_id' => 'event',
                'id' => 'event'
            );
            $RearrangeTool = new RequestRearrangeTool();
            $this->request->data = $RearrangeTool->rearrangeArray($this->request->data, $rearrangeRules);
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
                $tag = $this->Event->EventTag->Tag->find('first', array('recursive' => -1, 'conditions' => array('LOWER(Tag.name) LIKE' => strtolower(trim($tag_id)))));
                if (empty($tag)) {
                    return new CakeResponse(array('body'=> json_encode(array('saved' => false, 'errors' => 'Invalid ' . ($galaxy ? 'Galaxy' : 'Tag') . '.')), 'status'=>200, 'type' => 'json'));
                }
                $tag_id = $tag['Tag']['id'];
            }
            if (!is_numeric($id)) {
                $id = $this->request->data['Event']['id'];
            }
            $event = $this->Event->fetchSimpleEvent($this->Auth->user(), $id);
            if (empty($event)) {
                return new CakeResponse(array('body'=> json_encode(array('saved' => false, 'errors' => 'Invalid event.')), 'status'=>200, 'type' => 'json'));
            }
            // A uuid was authorised: MySQL would cast a digit-led one to another event's id.
            $id = (int)$event['Event']['id'];
            $eventTag = $this->Event->EventTag->find('first', array(
                'conditions' => array(
                    'event_id' => $id,
                    'tag_id' => $tag_id
                ),
                'recursive' => -1,
            ));
            if (!$eventTag) {
                return new CakeResponse(array('body'=> json_encode(array('saved' => false, 'errors' => 'Invalid event - ' . ($galaxy ? 'galaxy' : 'tag') . ' combination.')), 'status'=>200, 'type' => 'json'));
            }
            // org should allow to (un)tag too, so that an event that gets pushed can be (un)tagged locally by the owning org
            if (!$this->__canModifyTag($event, $eventTag['EventTag']['local'])) {
                return new CakeResponse(array('body'=> json_encode(array('saved' => false, 'errors' => 'You don\'t have permission to do that.')), 'status'=>200, 'type' => 'json'));
            }
            $this->Event->insertLock($this->Auth->user(), $id);
            $tag = $this->Event->EventTag->Tag->find('first', array(
                'conditions' => array('Tag.id' => $tag_id),
                'recursive' => -1,
                'fields' => array('Tag.name')
            ));
            if ($this->Event->EventTag->delete($eventTag['EventTag']['id'])) {
                if (empty($eventTag['EventTag']['local'])) {
                    $this->Event->unpublishEvent($event);
                }
                $log = ClassRegistry::init('Log');
                $log->createLogEntry($this->Auth->user(), 'tag', 'Event', $id, 'Removed tag (' . $tag_id . ') "' . $tag['Tag']['name'] . '" from event (' . $id . ')', 'Event (' . $id . ') untagged of Tag (' . $tag_id . ')');
                return new CakeResponse(array('body'=> json_encode(array('saved' => true, 'success' => ($galaxy ? 'Galaxy' : 'Tag') . ' removed.', 'check_publish' => empty($eventTag['EventTag']['local']))), 'status'=>200, 'type' => 'json'));
            } else {
                return new CakeResponse(array('body'=> json_encode(array('saved' => false, 'errors' => ($galaxy ? 'Galaxy' : 'Tag') . ' could not be removed.')), 'status'=>200, 'type' => 'json'));
            }
        }
    }

    /*
     * adhereToWarninglists is used when querying this function via the API
     * possible options:
     *  - false: (default) ignore warninglists
     *  - 'soft': Unset the IDS flag of all attributes hitting on a warninglist item
     *  - true / 'hard': Block attributes from being added that have a hit in the warninglists
     * returnMetaAttributes is a flag that will force the API to return the results of the
     * parsing directly for external further processing. The flag is a simple boolean flag (0||1)
     */
    public function freeTextImport($id, $adhereToWarninglists = false, $returnMetaAttributes = false)
    {
        $this->request->allowMethod(['post', 'get']);

        $event = $this->Event->fetchSimpleEvent($this->Auth->user(), $id);
        if (empty($event)) {
            throw new NotFoundException(__('Invalid event.'));
        }
        $this->set('event_id', $event['Event']['id']);
        // Overmind "Populate from…" modal: openModalPostChained POSTs the IOCs
        $overmindModal = $this->request->is('ajax') && $this->theme === 'Overmind';
        if ($overmindModal) {
            $this->layout = false;
        }
        if ($this->request->is('get')) {
            $this->layout = false;
            $this->request->data['MispAttribute']['event_id'] = $event['Event']['id'];

        } else if ($this->request->is('post')) {
            App::uses('ComplexTypeTool', 'Tools');
            $complexTypeTool = new ComplexTypeTool();
            $this->loadModel('Warninglist');
            $complexTypeTool->setTLDs($this->Warninglist->fetchTLDLists());
            $complexTypeTool->setSecurityVendorDomains($this->Warninglist->fetchSecurityVendorDomains());
            if (!isset($this->request->data['Attribute'])) {
                $this->request->data = array('Attribute' => $this->request->data);
            }
            if (!isset($this->request->data['Attribute']['value'])) {
                $this->request->data['Attribute'] = array('value' => $this->request->data['Attribute']);
            }
            if (isset($this->request->data['Attribute']['adhereToWarninglists'])) {
                $adhereToWarninglists = $this->request->data['Attribute']['adhereToWarninglists'];
            }
            $resultArray = $complexTypeTool->checkFreeText($this->request->data['Attribute']['value']);
            foreach ($resultArray as &$attribute) {
                $attribute['to_ids'] = $this->Event->Attribute->typeDefinitions[$attribute['default_type']]['to_ids'];
            }
            if ($this->_isRest()) {
                // Keep this 'types' format for rest response, but it is not necessary for UI
                foreach ($resultArray as $key => $r) {
                    $temp = array();
                    foreach ($r['types'] as $type) {
                        $temp[$type] = $type;
                    }
                    $resultArray[$key]['types'] = $temp;
                }
                if ($returnMetaAttributes || !empty($this->request->data['Attribute']['returnMetaAttributes'])) {
                    return $this->RestResponse->viewData($resultArray, $this->response->type());
                } else {
                    return $this->__pushFreetext(
                        $resultArray,
                        $event,
                        isset($this->request->data['Attribute']['distribution']) ? $this->request->data['Attribute']['distribution'] : false,
                        isset($this->request->data['Attribute']['sharing_group_id']) ? $this->request->data['Attribute']['sharing_group_id'] : false,
                        $adhereToWarninglists
                    );
                }
            }
            $this->Event->Attribute->fetchRelated($this->Auth->user(), $resultArray);
            $typeCategoryMapping = [
                'ip-src/ip-dst' => [
                    'Network activity' => 'Network activity',
                    'Payload delivery' => 'Payload delivery',
                    'External analysis' => 'External analysis'
                ],
            ];
            foreach ($this->Event->Attribute->categoryDefinitions as $k => $cat) {
                foreach ($cat['types'] as $type) {
                    $typeCategoryMapping[$type][$k] = $k;
                }
            }
            $distributions = $this->Event->Attribute->distributionLevels;
            $sgs = $this->Event->SharingGroup->fetchAllAuthorised($this->Auth->user(), 'name', 1);
            if (empty($sgs)) {
                unset($distributions[4]);
            }

            $this->set('proposals', !$this->__canModifyEvent($event));
            $this->set('distributions', $distributions);
            $this->set('sgs', $sgs);
            $this->set('event', $event);
            $this->set('mayModify', $this->__canModifyEvent($event));
            $this->set('typeDefinitions', $this->Event->Attribute->typeDefinitions);
            $this->set('typeCategoryMapping', $typeCategoryMapping);
            $this->set('defaultAttributeDistribution', $this->Event->Attribute->defaultDistribution());
            $this->set('resultArray', $resultArray);
            $this->set('importComment', '');
            $this->set('title_for_layout', __('Freetext Import Results'));
            $this->set('title', __('Freetext Import Results'));
            $this->set('missingTldLists', $this->Warninglist->missingTldLists());
            if ($overmindModal) {
                $this->set('suggestObjectTemplates', $this->__canModifyEvent($event));
                $this->render('freetext_resolution');
            } else {
                $this->render('resolved_attributes');
            }
        }
    }

    private function __pushFreetext($attributes, array $event, $distribution = false, $sg = false, $adhereToWarninglists = false)
    {
        if ($distribution === false) {
            if (Configure::read('MISP.default_attribute_distribution') != null) {
                $distribution = $this->Event->Attribute->defaultDistribution();
            } else {
                $distribution = 0;
            }
        }
        // prepare the default choices
        foreach ($attributes as $k => $attribute) {
            $attribute['type'] = $attribute['default_type'];
            unset($attribute['default_type']);
            unset($attribute['types']);
            if (isset($attribute['default_category'])) {
                $attribute['category'] = $attribute['default_category'];
                unset($attribute['default_category']);
            } else {
                $attribute['category'] = $this->Event->Attribute->typeDefinitions[$attribute['type']]['default_category'];
            }
            $attribute['distribution'] = $distribution;
            $attribute['event_id'] = $event['Event']['id'];
            $attributes[$k] = $attribute;
        }
        // actually save the attribute now
        $proposals = !$this->__canModifyEvent($event);
        $temp = $this->Event->processFreeTextDataRouter($this->Auth->user(), $attributes, $event['Event']['id'], '', $proposals, $adhereToWarninglists, empty(Configure::read('MISP.background_jobs')));
        if (empty(Configure::read('MISP.background_jobs'))) {
            $attributes = $temp;
        }
        // FIXME $attributes does not contain the ontheflyattributes
        $attributes = array_values($attributes);
        return $this->RestResponse->viewData($attributes, $this->response->type());
    }

    public function saveFreeText($id)
    {
        $this->request->allowMethod(['post']);
        $event = $this->Event->fetchSimpleEvent($this->Auth->user(), $id);
        if (!$event) {
            throw new NotFoundException(__('Invalid event.'));
        }
        $id = (int)$event['Event']['id'];
        if (isset($this->request->data['Attribute']['extension'])) {
            $fields = $this->request->data['Attribute'];
            $items = $this->__jsonField($fields['JsonObject'] ?? null);
            if (!is_array($items)) {
                return $this->__extensionImportRefused(400, ['JsonObject' => __('The results to import are missing.')]);
            }
            $comment = is_string($fields['default_comment'] ?? null) ? $fields['default_comment'] : '';
            return $this->__importIntoExtension($event, $fields, function (array $origin, $targetId) use ($items, $comment) {
                return $this->Event->saveFreeTextIntoExtension($this->Auth->user(), $origin, $targetId, $items, $comment);
            });
        }

        $this->Event->insertLock($this->Auth->user(), $id);
        $attributes = $this->_jsonDecode($this->request->data['Attribute']['JsonObject']);
        $defaultComment = $this->request->data['Attribute']['default_comment'];
        $proposals = !$this->__canModifyEvent($event) || (isset($this->request->data['Attribute']['force']) && $this->request->data['Attribute']['force']);
        $flashMessage = '';
        $objectGroups = $this->request->data['Attribute']['ObjectGroups'] ?? '';
        if ($objectGroups !== '') {
            if ($proposals) {
                throw new ForbiddenException(__('Objects can only be imported directly into events you can modify.'));
            }
            $groups = $this->_jsonDecode($objectGroups);
            if (!is_array($groups) || !is_array($attributes)) {
                throw new BadRequestException(__('Invalid freetext import data.'));
            }
            try {
                $count = $this->Event->Object->importFreetextObjects($event, $this->Auth->user(), $attributes, $groups, $defaultComment);
            } catch (BadRequestException $e) {
                if (!$this->request->is('ajax')) {
                    throw $e;
                }
                // The submitted form token was consumed. Let the user correct the rows and retry.
                return $this->RestResponse->throwException(400, $e->getMessage(), '', 'json', false, [], [
                    'csrfToken' => $this->request->params['_Token']['key'] ?? null,
                ]);
            }
            $flashMessage = __n('%s object imported.', '%s objects imported.', $count, $count);
        }
        if ($attributes || $flashMessage === '') {
            $flashMessage = trim($flashMessage . ' ' . $this->Event->processFreeTextDataRouter($this->Auth->user(), $attributes, $id, $defaultComment, $proposals));
        }
        $this->Flash->success($flashMessage);

        if ($this->request->is('ajax')) {
            return $this->RestResponse->viewData($flashMessage, $this->response->type());
        } else {
            $this->redirect(array('controller' => 'events', 'action' => 'view', $id));
        }
    }

    public function stix2()
    {
        $this->_legacyAPIRemap(array(
            'paramArray' => array(
                'key', 'id', 'withAttachment', 'tags', 'from', 'to', 'last'
            ),
            'request' => $this->request,
            'named_params' => $this->params['named'],
            'ordered_url_params' => func_get_args(),
            'injectedParams' => array(
                'returnFormat' => 'stix2'
            ),
            'alias' => array(
                'id' => 'eventid'
            )
        ));
        return $this->restSearch();
    }

    public function stix()
    {
        $this->_legacyAPIRemap(array(
            'paramArray' => array(
                'key', 'id', 'withAttachment', 'tags', 'from', 'to', 'last'
            ),
            'request' => $this->request,
            'named_params' => $this->params['named'],
            'ordered_url_params' => func_get_args(),
            'injectedParams' => array(
                'returnFormat' => 'stix'
            ),
            'alias' => array(
                'id' => 'eventid'
            )
        ));
        return $this->restSearch();
    }

    public function filterEventIdsForPush()
    {
        if (!$this->request->is('post')) {
            throw new MethodNotAllowedException(__('This endpoint requires a POST request.'));
        }

        $incomingUuids = [];
        $incomingEvents = [];
        foreach ($this->request->data as $event) {
            $incomingUuids[] = $event['Event']['uuid'];
            $incomingEvents[$event['Event']['uuid']] = $event['Event']['timestamp'];
        }
        $events = $this->Event->find('all', [
            'conditions' => ['Event.uuid' => $incomingUuids],
            'recursive' => -1,
            'fields' => ['Event.uuid', 'Event.timestamp', 'Event.locked'],
        ]);
        foreach ($events as $event) {
            if ($event['Event']['timestamp'] >= $incomingEvents[$event['Event']['uuid']]) {
                unset($incomingEvents[$event['Event']['uuid']]);
                continue;
            }
            if ($event['Event']['locked'] == 0) {
                unset($incomingEvents[$event['Event']['uuid']]);
            }
        }
        return $this->RestResponse->viewData(array_keys($incomingEvents), $this->response->type());
    }

    public function pushProposals($uuid)
    {
        $message= "";
        $success = true;
        $counter = 0;
        if (!$this->userRole['perm_sync'] || !$this->userRole['perm_add']) {
            throw new MethodNotAllowedException(__('You do not have the permission to do that.'));
        }
        if ($this->request->is('post')) {
            $event = $this->Event->fetchSimpleEvent($this->Auth->user(), $uuid, [
                'fields' => ['Event.id', 'Event.uuid', 'Event.org_id'],
            ]);
            if (empty($event)) {
                $message = "Event not found.";
                $success = false;
            } else {
                foreach ($this->request->data as $sa) {
                    $result = $this->Event->ShadowAttribute->capture($sa, $this->Auth->user(), $event);
                    if ($result) {
                        $counter++;
                    } else if ($result === false) {
                        $message = "Some of the proposals could not be saved.";
                        $success = false;
                    }
                }
            }
            if ($success) {
                if ($counter) {
                    $message = $counter . " Proposal(s) added.";
                } else {
                    $message = "Nothing to update.";
                }
            }
            $this->set('data', array('success' => $success, 'message' => $message, 'counter' => $counter));
            $this->set('_serialize', 'data');
        }
    }

    public function exportChoice($id)
    {
        $event = $this->Event->fetchSimpleEvent($this->Auth->user(), $id);
        if (empty($event)) {
            throw new NotFoundException(__('Event not found or you are not authorised to view it.'));
        }
        $id = $event['Event']['id'];
        $exports = array(
            'json' => array(
                'url' => $this->baseurl . '/events/restSearch/json/includeAnalystData:1/eventid:' . $id . '.json',
                'text' => __('MISP JSON (metadata + all attributes)'),
                'requiresPublished' => false,
                'checkbox' => true,
                'checkbox_text' => __('Encode Attachments'),
                'checkbox_set' => $this->baseurl . '/events/restSearch/json/withAttachments:1/includeAnalystData:1/eventid:' . $id . '.json',
                'checkbox_default' => true,
            ),
            'xml' => array(
                'url' => $this->baseurl . '/events/restSearch/xml/eventid:' . $id . '.xml',
                'text' => __('MISP XML (metadata + all attributes)'),
                'requiresPublished' => false,
                'checkbox' => true,
                'checkbox_text' => __('Encode Attachments'),
                'checkbox_set' => $this->baseurl . '/events/restSearch/xml/eventid:' . $id . '/withAttachments:1.xml',
                'checkbox_default' => true,
            ),
            'xlsx' => array(
                'url' => $this->baseurl . '/events/restSearch/returnFormat:xlsx/to_ids:1/published:1/includeContext:0/eventid:' . $id,
                'text' => __('XLSX (Excel)'),
                'requiresPublished' => false,
                'checkbox' => true,
                'checkbox_text' => __('Include non-IDS marked attributes'),
                'checkbox_set' => $this->baseurl . '/events/restSearch/returnFormat:xlsx/to_ids:1||0/published:1||0/includeContext:0/eventid:' . $id,
            ),
            'xlsx_with_context' => array(
                'url' => $this->baseurl . '/events/restSearch/returnFormat:xlsx/to_ids:1/published:1/includeContext:1/eventid:' . $id,
                'text' => __('XLSX (Excel) with additional context'),
                'requiresPublished' => false,
                'checkbox' => true,
                'checkbox_text' => __('Include non-IDS marked attributes'),
                'checkbox_set' => $this->baseurl . '/events/restSearch/returnFormat:xlsx/to_ids:1||0/published:1||0/includeContext:1/eventid:' . $id,
            ),
            'csv' => array(
                'url' => $this->baseurl . '/events/restSearch/returnFormat:csv/to_ids:1/published:1/includeContext:0/eventid:' . $id,
                'text' => __('CSV (NOT FOR EXCEL)'),
                'requiresPublished' => false,
                'checkbox' => true,
                'checkbox_text' => __('Include non-IDS marked attributes'),
                'checkbox_set' => $this->baseurl . '/events/restSearch/returnFormat:csv/to_ids:1||0/published:1||0/includeContext:0/eventid:' . $id,
            ),
            'csv_with_context' => array(
                'url' => $this->baseurl . '/events/restSearch/returnFormat:csv/to_ids:1/published:1/includeContext:1/eventid:' . $id,
                'text' => __('CSV with additional context (NOT FOR EXCEL)'),
                'requiresPublished' => false,
                'checkbox' => true,
                'checkbox_text' => __('Include non-IDS marked attributes'),
                'checkbox_set' => $this->baseurl . '/events/restSearch/returnFormat:csv/to_ids:1||0/published:1||0/includeContext:1/eventid:' . $id,
            ),
            'stix_xml' => array(
                'url' => $this->baseurl . '/events/restSearch/stix/eventid:' . $id,
                'text' => __('STIX 1 XML (metadata + all attributes)'),
                'requiresPublished' => false,
                'checkbox' => true,
                'checkbox_text' => __('Encode Attachments'),
                'checkbox_set' => $this->baseurl . '/events/restSearch/stix/eventid:' . $id . '/withAttachments:1',
            ),
            'stix2_json' => array(
                'url' => $this->baseurl . '/events/restSearch/stix2/eventid:' . $id,
                'text' => 'STIX 2',
                'requiresPublished' => false,
                'checkbox' => true,
                'checkbox_text' => __('Encode Attachments'),
                'checkbox_set' => $this->baseurl . '/events/restSearch/stix2/eventid:' . $id . '/withAttachments:1',
            ),
            'rpz' => array(
                'url' => $this->baseurl . '/attributes/restSearch/returnFormat:rpz/published:1||0/eventid:' . $id,
                'text' => __('RPZ Zone file'),
                'requiresPublished' => false,
                'checkbox' => false,
            ),
            'suricata' => array(
                'url' => $this->baseurl . '/events/restSearch/returnFormat:suricata/published:1||0/eventid:' . $id,
                'text' => __('Suricata rules'),
                'requiresPublished' => false,
                'checkbox' => false,
            ),
            'snort' => array(
                'url' => $this->baseurl . '/events/restSearch/returnFormat:snort/published:1||0/eventid:' . $id,
                'text' => __('Snort rules'),
                'requiresPublished' => false,
                'checkbox' => false,
            ),
            'bro' => array(
                'url' => $this->baseurl . '/attributes/bro/download/all/false/' . $id,
                // 'url' => $this->baseurl . '/attributes/restSearch/returnFormat:bro/published:1||0/eventid:' . $id,
                'text' => __('Bro rules'),
                'requiresPublished' => false,
                'checkbox' => false,
            ),
            'text' => array(
                'text' => __('Export all attribute values as a text file'),
                'url' => $this->baseurl . '/attributes/restSearch/returnFormat:text/published:1||0/eventid:' . $id,
                'requiresPublished' => false,
                'checkbox' => true,
                'checkbox_text' => __('Include non-IDS marked attributes'),
                'checkbox_set' => $this->baseurl . '/attributes/restSearch/returnFormat:text/published:1||0/to_ids:1||0/eventid:' . $id,
            ),
        );
        if ($event['Event']['published'] == 0) {
            foreach ($exports as $k => $export) {
                if ($export['requiresPublished']) {
                    unset($exports[$k]);
                }
            }
            $exports['xlsx'] = array(
                'url' => $this->baseurl . '/events/restSearch/returnFormat:xlsx/includeContext:0/eventid:' . $id,
                'text' => __('XLSX (Excel) (event not published, IDS flag ignored)'),
                'requiresPublished' => false,
                'checkbox' => false,
            );
            $exports['csv'] = array(
                'url' => $this->baseurl . '/events/restSearch/returnFormat:csv/includeContext:0/eventid:' . $id,
                'text' => __('CSV (NOT FOR EXCEL, event not published, IDS flag ignored)'),
                'requiresPublished' => false,
                'checkbox' => false,
            );
        }
        $this->loadModel('Module');
        $modules = $this->Module->getEnabledModules($this->Auth->user(), false, 'Export');
        if (is_array($modules) && !empty($modules)) {
            foreach ($modules['modules'] as $module) {
                $exports[$module['name']] = array(
                    'url' => $this->baseurl . '/events/exportModule/' . $module['name'] . '/' . $id,
                    'text' => Inflector::humanize($module['name']),
                    'requiresPublished' => true,
                    'checkbox' => false,
                );
            }
        }
        $this->set('exports', $exports);
        $this->set('id', $id);
        $this->render('ajax/exportChoice');
    }

    public function importChoice($id = false, $scope = 'event')
    {
        if ($scope === 'event') {
            $event = $this->Event->fetchSimpleEvent($this->Auth->user(), $id);
            if (empty($event)) {
                throw new NotFoundException(__('Event not found or you are not authorised to view it.'));
            }
            $imports = array(
                'MISP JSON' => array(
                    'url' => $this->baseurl . '/events/populate/'.$id,
                    'text' => __('Populate using a JSON file containing MISP event content data'),
                    'ajax' => false
                ),
                'freetext' => array(
                    'url' => $this->baseurl . '/events/freeTextImport/' . $id,
                    'text' => __('Freetext Import'),
                    'ajax' => true,
                    'target' => 'popover_form'
                ),
                'Forensic analysis' => array(
                    'url' => $this->baseurl . '/events/upload_analysis_file/'.$id,
                    'text' => __('(Experimental) Forensic analysis - Mactime'),
                    'ajax' => false,
                )
            );
            $this->loadModel('Module');
            $modules = $this->Module->getEnabledModules($this->Auth->user(), false, 'Import');
            if (is_array($modules) && !empty($modules)) {
                foreach ($modules['modules'] as $module) {
                    $imports[$module['name']] = array(
                        'url' => $this->baseurl . '/events/importModule/' . $module['name'] . '/' . $id,
                        'text' => Inflector::humanize($module['name']),
                        'ajax' => false,
                    );
                }
            }
        } else {
            $imports = array(
                'MISP' => array(
                    'url' => $this->baseurl . '/events/add_misp_export',
                    'text' => __('MISP standard (recommended exchange format - lossless)'),
                    'ajax' => false,
                    'bold' => true,
                ),
                'STIX' => array(
                    'url' => $this->baseurl . '/events/upload_stix',
                    'text' => __('STIX 1.x format (lossy)'),
                    'ajax' => false,
                ),
                'STIX2' => array(
                    'url' => $this->baseurl . '/events/upload_stix/2',
                    'text' => __('STIX 2.x format (lossy)'),
                    'ajax' => false,
                )
            );
        }
        $this->set('imports', $imports);
        $this->set('id', $id);
        $this->render('ajax/importChoice');
    }

    // API for pushing samples to MISP
    // Either send it to an existing event, or let MISP create a new one automatically
    public function upload_sample($event_id = null, $advanced = false)
    {
        $this->loadModel('Log');
        $hashes = array('md5' => 'malware-sample', 'sha1' => 'filename|sha1', 'sha256' => 'filename|sha256');
        $categoryDefinitions = $this->Event->Attribute->categoryDefinitions;
        $categories = array();
        foreach ($categoryDefinitions as $k => $v) {
            if (in_array('malware-sample', $v['types']) && !in_array($k, $categories)) {
                $categories[] = $k;
            }
        }
        $default_distribution = !empty(Configure::read('MISP.default_attribute_distribution')) ? Configure::read('MISP.default_attribute_distribution') : 5;
        if ($default_distribution == 'event') {
            $default_distribution = 5;
        }
        // #TODO i18n
        $parameter_options = array(
                'distribution' => array('valid_options' => array(0, 1, 2, 3, 5), 'default' => $default_distribution),
                'threat_level_id' => array('valid_options' => array(1, 2, 3, 4), 'default' => 4),
                'analysis' => array('valid_options' => array(0, 1, 2), 'default' => 0),
                'info' => array('default' =>  'Malware samples uploaded on ' . date('Y-m-d')),
                'to_ids' => array('valid_options' => array(0, 1), 'default' => 1),
                'category' => array('valid_options' => $categories, 'default' => 'Payload installation'),
                'comment' => array('default' => '')
        );

        if (!$this->userRole['perm_auth']) {
            throw new MethodNotAllowedException(__('This functionality requires API key access.'));
        }
        if (!$this->request->is('post')) {
            throw new MethodNotAllowedException(__('Please POST the samples as described on the automation page.'));
        }
        if ($this->response->type() === 'application/json') {
            $data = $this->request->input('json_decode', true);
        } elseif ($this->response->type() === 'application/xml') {
            $data = $this->request->data;
        } else {
            throw new BadRequestException(__('Please POST the samples as described on the automation page.'));
        }

        if (isset($data['request'])) {
            $data = $data['request'];
        }
        foreach ($parameter_options as $k => $v) {
            if (isset($data[$k])) {
                if (isset($v['valid_options']) && !in_array($data[$k], $v['valid_options'])) {
                    $data['settings'][$k] = $v['default'];
                } else {
                    $data['settings'][$k] = $data[$k];
                }
                unset($data[$k]);
            } else {
                $data['settings'][$k] = $v['default'];
            }
        }
        if (isset($data['files'])) {
            foreach ($data['files'] as $k => $file) {
                if (!isset($file['filename']) || !isset($file['data'])) {
                    unset($data['files'][$k]);
                } else {
                    $data['files'][$k]['md5'] = md5(base64_decode($file['data']));
                }
            }
        }

        if (empty($data['files'])) {
            throw new BadRequestException(__('No samples received, or samples not in the correct format. Please refer to the API documentation on the automation page.'));
        }
        if (isset($event_id)) {
            $data['settings']['event_id'] = $event_id;
        }
        if (isset($data['settings']['event_id'])) {
            $this->Event->id = $data['settings']['event_id'];
            if (!$this->Event->exists()) {
                throw new NotFoundException(__('Event not found'));
            }
        }
        if (isset($data['advanced'])) {
            $advanced = $data['advanced'];
        }

        // check if the user has permission to create attributes for an event, if the event ID has been passed
        // If not, create an event
        if (isset($data['settings']['event_id']) && !empty($data['settings']['event_id']) && is_numeric($data['settings']['event_id'])) {
            $conditions = array('Event.id' => $data['settings']['event_id']);
            if (!$this->_isSiteAdmin()) {
                $conditions[] = array('Event.orgc_id' => $this->Auth->user('org_id'));
                if (!$this->userRole['perm_modify_org']) {
                    $conditions[] = array('Event.user_id' => $this->Auth->user('id'));
                }
            }
            $event = $this->Event->find('first', array(
                'recursive' => -1,
                'conditions' => $conditions,
                'fields' => array('id', 'protected'),
            ));
            if (empty($event)) {
                throw new NotFoundException(__('Event not found.'));
            }
            $this->Event->assertNotProtectedFromSyncUser($this->Auth->user(), $event);
            $this->Event->insertLock($this->Auth->user(), $event['Event']['id']);
            $this->Event->id = $data['settings']['event_id'];
            $date = new DateTime();
            $this->Event->saveField('timestamp', $date->getTimestamp());
            $this->Event->saveField('published', 0);
        } else {
            $this->Event->create();
            if ($data['settings']['distribution'] == 5) {
                throw new BadRequestException(__('Distribution level 5 is not supported when uploading a sample without passing an event ID. Distribution level 5 is meant to take on the distribution level of an existing event.'));
            }
            $result = $this->Event->save(
                array(
                    'info' => $data['settings']['info'],
                    'analysis' => $data['settings']['analysis'],
                    'threat_level_id' => $data['settings']['threat_level_id'],
                    'distribution' => $data['settings']['distribution'],
                    'date' => date('Y-m-d'),
                    'orgc_id' => $this->Auth->user('org_id'),
                    'org_id' => $this->Auth->user('org_id'),
                    'user_id' => $this->Auth->user('id'),
                )
            );
            if (!$result) {
                $this->Log->saveOrFailSilently(array(
                        'org' => $this->Auth->user('Organisation')['name'],
                        'model' => 'Event',
                        'model_id' => 0,
                        'email' => $this->Auth->user('email'),
                        'action' => 'upload_sample',
                        'user_id' => $this->Auth->user('id'),
                        'title' => 'Error: Failed to create event using the upload sample functionality',
                        'change' => 'There was an issue creating an event (' . $data['settings']['info'] . '). The validation errors were: ' . json_encode($this->Event->validationErrors),
                ));
                throw new BadRequestException(__('The creation of a new event with the supplied information has failed.'));
            }
            $data['settings']['event_id'] = $this->Event->id;
            $event_id = $this->Event->id;
        }

        if (!isset($data['settings']['to_ids']) || !in_array($data['settings']['to_ids'], array('0', '1', 0, 1))) {
            $data['settings']['to_ids'] = 1;
        }
        $successCount = 0;
        $errors = array();
        App::uses('FileAccessTool', 'Tools');
        foreach ($data['files'] as $file) {
            $tmpdir = Configure::read('MISP.tmpdir') ? Configure::read('MISP.tmpdir') : APP . 'tmp';
            $tmpfile = FileAccessTool::createTempFile($tmpdir, $prefix = 'MISP_upload');
            FileAccessTool::writeToFile($tmpfile, base64_decode($file['data']));
            $tmpfile = new File($tmpfile);
            if ($advanced) {
                $result = $this->Event->Attribute->advancedAddMalwareSample(
                    $event_id,
                    $data['settings'],
                    $file['filename'],
                    $tmpfile
                );
                if ($result) {
                    $successCount++;
                } else {
                    $errors[] = $file['filename'];
                }
            } else {
                $result = $this->Event->Attribute->simpleAddMalwareSample(
                    $event_id,
                    $data['settings'],
                    $file['filename'],
                    $tmpfile
                );
                if ($result) {
                    $successCount++;
                } else {
                    $errors[] = $file['filename'];
                }
            }
            if (!empty($result)) {
                foreach ($result['Object'] as $object) {
                    if (isset($data['settings']['distribution'])) {
                        $object['distribution'] = $data['settings']['distribution'];
                    }
                    $object['sharing_group_id'] = isset($data['settings']['sharing_group_id']) ? $data['settings']['sharing_group_id'] : 0;
                    if (!empty($object['Attribute'])) {
                        foreach ($object['Attribute'] as $k => $attribute) {
                            if ($attribute['value'] == $tmpfile->name) {
                                $object['Attribute'][$k]['value'] = $file['filename'];
                            }
                            if (isset($data['settings']['distribution'])) {
                                $object['Attribute'][$k]['distribution'] = $data['settings']['distribution'];
                            }
                            $object['Attribute'][$k]['sharing_group_id'] = isset($data['settings']['sharing_group_id']) ? $data['settings']['sharing_group_id'] : 0;
                        }
                    }
                    $this->loadModel('MispObject');
                    $this->MispObject->captureObject(array('Object' => $object), $event_id, $this->Auth->user());
                }
                if (!empty($result['ObjectReference'])) {
                    foreach ($result['ObjectReference'] as $reference) {
                        $this->MispObject->ObjectReference->smartSave($reference, $event_id);
                    }
                }
            }
            FileAccessTool::deleteFile($tmpfile->path);
        }
        if (!empty($errors)) {
            $this->set('errors', $errors);
            if ($successCount > 0) {
                $this->set('name', 'Partial success');
                $this->set('message', 'Successfully saved ' . $successCount . ' sample(s), but some samples could not be saved.');
                $this->set('url', $this->baseurl . '/events/view/' . $data['settings']['event_id']);
                $this->set('id', $data['settings']['event_id']);
                $this->set('_serialize', array('name', 'message', 'url', 'id', 'errors'));
            } else {
                $this->set('name', 'Failed');
                $this->set('message', 'Failed to save any of the supplied samples.');
                $this->set('_serialize', array('name', 'message', 'errors'));
            }
        } else {
            $this->set('name', 'Success');
            $this->set('message', 'Success, saved all attributes.');
            $this->set('url', $this->baseurl . '/events/view/' . $data['settings']['event_id']);
            $this->set('id', $data['settings']['event_id']);
            $this->set('_serialize', array('name', 'message', 'url', 'id'));
        }
        $this->view($data['settings']['event_id']);
        $this->render('view');
    }

    public function viewGraph($id)
    {
        $event = $this->Event->fetchSimpleEvent($this->Auth->user(), $id);
        if (empty($event)) {
            throw new NotFoundException(__('Invalid Event.'));
        }

        $this->set('event', $event);
        $this->set('scope', 'event');
        $this->set('mayModify', $this->__canModifyEvent($event));
        $this->set('mayPublish', $this->__canPublishEvent($event));
        $this->set('id', $event['Event']['id']);
    }

    public function updateGraph($id, $type = 'event')
    {
        $user = $this->_closeSession();

        $validTools = array('event', 'galaxy', 'tag');
        if (!in_array($type, $validTools, true)) {
            throw new MethodNotAllowedException(__('Invalid type.'));
        }

        $this->loadModel('Taxonomy');
        $this->loadModel('GalaxyCluster');
        App::uses('CorrelationGraphTool', 'Tools');

        $data = $this->request->is('post') ? $this->request->data : array();
        $grapher = new CorrelationGraphTool($this->Event, $this->Taxonomy, $this->GalaxyCluster, $user, $data);
        $json = $grapher->buildGraphJson($id, $type);
        array_walk_recursive($json, function (&$item, $key) {
            if (!mb_detect_encoding($item, 'utf-8', true)) {
                $item = utf8_encode($item);
            }
        });
        return $this->RestResponse->viewData($json, 'json');
    }

    private function __genDistributionGraph($id, $type = 'event', $extended = 0, $user = null)
    {
        $validTools = array('event');
        if (!in_array($type, $validTools)) {
            throw new MethodNotAllowedException(__('Invalid type.'));
        }

        $this->loadModel('Server');
        $servers = $this->Server->find('column', array(
            'fields' => array('Server.name'),
        ));

        App::uses('DistributionGraphTool', 'Tools');
        $user = $user ?: $this->Auth->user();
        $grapher = new DistributionGraphTool($this->Event, $servers, $user, $extended);
        $json = $grapher->get_distributions_graph($id);

        array_walk_recursive($json, function (&$item, $key) {
            if (!mb_detect_encoding($item, 'utf-8', true)) {
                $item = utf8_encode($item);
            }
        });
        return $json;
    }

    public function getEventTimeline($id, $type = 'event')
    {
        $validTools = array('event');
        if (!in_array($type, $validTools)) {
            throw new MethodNotAllowedException('Invalid type.');
        }
        App::uses('EventTimelineTool', 'Tools');
        $grapher = new EventTimelineTool();
        $data = $this->request->is('post') ? $this->request->data : array();
        $dataFiltering = array_key_exists('filtering', $data) ? $data['filtering'] : array();
        $scope = isset($data['scope']) ? $data['scope'] : 'seen';

        $extended = isset($this->params['named']['extended']) ? 1 : 0;

        $grapher->construct($this->Event, $this->Auth->user(), $dataFiltering, $extended);
        if ($scope == 'seen') {
            $json = $grapher->get_timeline($id);
        } elseif ($scope == 'sightings') {
            $json = $grapher->get_sighting_timeline($id);
        }

        array_walk_recursive($json, function (&$item, $key) {
            if (!mb_detect_encoding($item, 'utf-8', true)) {
                $item = utf8_encode($item);
            }
        });
        return $this->RestResponse->viewData($json, 'json');
    }

    public function getDistributionGraph($id, $type = 'event')
    {
        $user = $this->_closeSession();
        $extended = isset($this->params['named']['extended']) ? 1 : 0;
        $json = $this->__genDistributionGraph($id, $type, $extended, $user);
        return $this->RestResponse->viewData($json, 'json');
    }

    /**
     * GET: the event's own correlation counts. POST with `attribute_uuids`:
     * those of other events' attributes drawn beside it.
     */
    public function correlationCounts($id)
    {
        $this->request->allowMethod(['get', 'post']);
        $user = $this->Auth->user();
        $event = $this->Event->fetchSimpleEvent($user, $id, ['fields' => ['Event.id']]);
        if (empty($event)) {
            throw new NotFoundException(__('Invalid event'));
        }
        $eventId = (int)$event['Event']['id'];
        if ($this->request->is('post')) {
            $data = $this->request->data;
            $uuids = isset($data['attribute_uuids']) && is_array($data['attribute_uuids']) ? $data['attribute_uuids'] : [];
            $counts = $this->Event->getForeignCorrelationCounts($user, $eventId, $uuids);
            return $this->RestResponse->viewData($counts, 'json');
        }
        $counts = $this->Event->getCorrelationCounts($user, $eventId);
        return $this->RestResponse->viewData($counts, 'json');
    }

    public function correlatedAttributes($id)
    {
        $this->request->allowMethod(['post']);
        $user = $this->Auth->user();
        $event = $this->Event->fetchSimpleEvent($user, $id, ['fields' => ['Event.id']]);
        if (empty($event)) {
            throw new NotFoundException(__('Invalid event'));
        }
        $data = $this->request->data;
        $uuids = isset($data['attribute_uuids']) && is_array($data['attribute_uuids']) ? $data['attribute_uuids'] : [];
        $eventIds = isset($data['event_ids']) && is_array($data['event_ids']) ? $data['event_ids'] : [];
        $correlated = $this->Event->getCorrelatedAttributes($user, (int)$event['Event']['id'], $uuids, $eventIds);
        $pairs = $correlated['pairs'];
        $related = array_unique(array_column(array_column($pairs, 'Event'), 'id'));
        $events = $this->Event->correlatedEventCards($user, $related);
        $priorities = $this->Event->Object->ObjectTemplate->uiPrioritiesFor(array_values($correlated['objects']));
        return $this->RestResponse->viewData([
            'pairs' => $pairs,
            'events' => $events ?: new stdClass(),
            'objects' => $correlated['objects'] ?: new stdClass(),
            'ui_priorities' => $priorities ?: new stdClass(),
        ], 'json');
    }

    /**
     * One slice of an event's attributes, landed by object: counted with
     * `count`, fetched without it.
     */
    public function cardElements($id)
    {
        $this->request->allowMethod(['post']);
        $user = $this->Auth->user();
        $event = $this->Event->fetchSimpleEvent($user, $id, ['fields' => ['Event.id']]);
        if (empty($event)) {
            throw new NotFoundException(__('Invalid event'));
        }
        $eventId = (int)$event['Event']['id'];
        $data = $this->request->data;
        $strings = function ($key) use ($data) {
            $values = isset($data[$key]) && is_array($data[$key]) ? $data[$key] : [];
            return array_values(array_filter($values, function ($v) {
                return is_string($v) && $v !== '';
            }));
        };
        $options = [
            'slice' => in_array($data['slice'] ?? null, ['ids', 'network'], true) ? $data['slice'] : 'all',
            'q' => isset($data['q']) && is_string($data['q']) ? trim($data['q']) : '',
            'types' => $strings('types'),
            'category' => isset($data['category']) && is_string($data['category']) ? $data['category'] : '',
            'ids' => isset($data['ids']) && is_bool($data['ids']) ? $data['ids'] : null,
            'exclude' => $strings('exclude'),
        ];
        $counts = $this->Event->cardElementCounts($user, $eventId, $options);
        if (!empty($data['count'])) {
            return $this->RestResponse->viewData([
                'total' => $counts['total'],
                'by_type' => $counts['by_type'] ?: new stdClass(),
                'by_category' => $counts['by_category'] ?: new stdClass(),
            ], 'json');
        }
        // The canvas budget: a run the explorer refuses is refused here too.
        $budget = 1500;
        if ($counts['total'] > $budget) {
            throw new BadRequestException(__('%s elements to land, above the limit of %s. Narrow the search.', $counts['total'], $budget));
        }
        $elements = $this->Event->cardElements($user, $eventId, $options);
        $cards = $this->Event->correlatedEventCards($user, [$eventId]);
        $priorities = $this->Event->Object->ObjectTemplate->uiPrioritiesFor(array_values($elements['objects']));
        return $this->RestResponse->viewData([
            'attributes' => $elements['attributes'],
            'objects' => $elements['objects'] ?: new stdClass(),
            'matched' => $elements['matched'],
            'event' => $cards[$eventId] ?? null,
            'ui_priorities' => $priorities ?: new stdClass(),
        ], 'json');
    }

    /**
     * The Pivot Explorer's graph of an event. GET: the elements it opens on,
     * as the event view shapes them, with `meta`. POST: what else it can
     * bring — `mode` 'elements', 'labels' or 'feed-hits' — counted with
     * `count`, fetched without it.
     */
    public function graph($id)
    {
        $this->request->allowMethod(['get', 'post']);
        $user = $this->Auth->user();
        $event = $this->Event->fetchSimpleEvent($user, $id, [
            'fields' => ['Event.id', 'Event.uuid', 'Event.timestamp', 'Event.attribute_count'],
        ]);
        if (empty($event)) {
            throw new NotFoundException(__('Invalid event'));
        }
        $event = $event['Event'];
        App::uses('PivotGraphTool', 'Tools/PivotExplorer');
        $tool = new PivotGraphTool($this->Event);
        if ($this->request->is('get')) {
            return $this->RestResponse->viewData($tool->seed($user, $event), 'json');
        }

        $data = $this->request->data;
        $strings = function ($key) use ($data) {
            $values = isset($data[$key]) && is_array($data[$key]) ? $data[$key] : [];
            return array_values(array_filter($values, function ($v) {
                return is_string($v) && $v !== '';
            }));
        };
        $text = function ($key) use ($data) {
            return isset($data[$key]) && is_string($data[$key]) ? trim($data[$key]) : '';
        };
        $count = !empty($data['count']);
        $mode = $data['mode'] ?? 'elements';
        $tooMany = __('More than %s elements to land. Narrow the search.', PivotSeed::NODE_BUDGET);

        if ($mode === 'labels') {
            return $this->RestResponse->viewData($tool->labels($user, (int)$event['id']), 'json');
        }
        if ($mode === 'feed-hits') {
            $hits = $tool->feedHits($user, $event, [
                'q' => $text('q'),
                'exclude' => $strings('exclude'),
            ]);
            if ($count) {
                $counts = PivotGraphTool::countHits($hits['rows'], $text('source'));
                return $this->RestResponse->viewData([
                    'total' => $counts['total'],
                    'by_source' => $counts['by_source'] ?: new stdClass(),
                    'sources' => $hits['sources'] ?: new stdClass(),
                ], 'json');
            }
            $payload = $tool->fetchHits($user, (int)$event['id'], PivotGraphTool::fromSource($hits['rows'], $text('source')));
            if ($payload === null) {
                throw new BadRequestException($tooMany);
            }
            return $this->RestResponse->viewData($payload, 'json');
        }

        $options = [
            'q' => $text('q'),
            'kinds' => isset($data['kinds'])
                ? array_values(array_intersect($strings('kinds'), ['attribute', 'object']))
                : ['attribute', 'object'],
            'category' => $text('category'),
            'exclude' => $strings('exclude'),
        ];
        if ($count) {
            return $this->RestResponse->viewData($tool->countElements($user, (int)$event['id'], $options), 'json');
        }
        $payload = $tool->fetchElements($user, (int)$event['id'], $options);
        if ($payload === null) {
            throw new BadRequestException($tooMany);
        }
        return $this->RestResponse->viewData($payload, 'json');
    }

    /**
     * Events carrying these tags, leaving out event $id; 0 leaves out none.
     */
    public function taggedEvents($id)
    {
        $this->request->allowMethod(['post']);
        $user = $this->Auth->user();
        $eventId = 0;
        if ((string)$id !== '0') {
            $event = $this->Event->fetchSimpleEvent($user, $id, ['fields' => ['Event.id']]);
            if (empty($event)) {
                throw new NotFoundException(__('Invalid event'));
            }
            $eventId = (int)$event['Event']['id'];
        }
        $data = $this->request->data;
        $tags = isset($data['tags']) && is_array($data['tags']) ? $data['tags'] : [];
        $mode = isset($data['mode']) && $data['mode'] === 'or' ? 'or' : 'and';
        $result = $this->Event->taggedEventCards($user, $eventId, $tags, $mode);
        return $this->RestResponse->viewData($result, 'json');
    }

    public function getEventGraphReferences($id, $type = 'event')
    {
        $validTools = array('event');
        if (!in_array($type, $validTools)) {
            throw new MethodNotAllowedException(__('Invalid type.'));
        }
        $this->loadModel('Tag');
        App::uses('EventGraphTool', 'Tools');
        $grapher = new EventGraphTool();
        $data = $this->request->is('post') ? $this->request->data : array();

        $extended = isset($this->params['named']['extended']) ? 1 : 0;

        $grapher->construct($this->Event, $this->Tag, $this->Auth->user(), $data['filtering'], $extended);
        $json = $grapher->get_references($id);

        array_walk_recursive($json, function (&$item, $key) {
            if (!mb_detect_encoding($item, 'utf-8', true)) {
                $item = utf8_encode($item);
            }
        });
        return $this->RestResponse->viewData($json, 'json');
    }

    public function getEventGraphTags($id, $type = 'event')
    {
        $validTools = array('event');
        if (!in_array($type, $validTools)) {
            throw new MethodNotAllowedException(__('Invalid type.'));
        }
        $this->loadModel('Tag');
        App::uses('EventGraphTool', 'Tools');
        $grapher = new EventGraphTool();
        $data = $this->request->is('post') ? $this->request->data : array();

        $extended = isset($this->params['named']['extended']) ? 1 : 0;

        $grapher->construct($this->Event, $this->Tag, $this->Auth->user(), $data['filtering'], $extended);
        $json = $grapher->get_tags($id);

        array_walk_recursive($json, function (&$item, $key) {
            if (!mb_detect_encoding($item, 'utf-8', true)) {
                $item = utf8_encode($item);
            }
        });
        return $this->RestResponse->viewData($json, 'json');
    }

    public function getEventGraphGeneric($id, $type = 'event')
    {
        $validTools = array('event');
        if (!in_array($type, $validTools)) {
            throw new MethodNotAllowedException(__('Invalid type.'));
        }
        $this->loadModel('Tag');
        App::uses('EventGraphTool', 'Tools');
        $grapher = new EventGraphTool();
        $data = $this->request->is('post') ? $this->request->data : array();

        $extended = isset($this->params['named']['extended']) ? 1 : 0;

        $grapher->construct($this->Event, $this->Tag, $this->Auth->user(), $data['filtering'], $extended);
        if (!array_key_exists('keyType', $data)) {
            $keyType = ''; // empty key
        } else {
            $keyType = $data['keyType'];
        }
        $json = $grapher->get_generic_from_key($id, $keyType);

        array_walk_recursive($json, function (&$item, $key) {
            if (!mb_detect_encoding($item, 'utf-8', true)) {
                $item = utf8_encode($item);
            }
        });
        return $this->RestResponse->viewData($json, 'json');
    }

    public function getReferenceData($uuid, $type = 'reference')
    {
        $validTools = array('reference');
        if (!in_array($type, $validTools)) {
            throw new MethodNotAllowedException(__('Invalid type.'));
        }
        App::uses('EventGraphTool', 'Tools');
        $grapher = new EventGraphTool();
        $data = $this->request->is('post') ? $this->request->data : array();
        $grapher->construct_for_ref($this->Event->Object, $this->Auth->user());
        $json = $grapher->get_reference_data($uuid);

        array_walk_recursive($json, function (&$item, $key) {
            if (!mb_detect_encoding($item, 'utf-8', true)) {
                $item = utf8_encode($item);
            }
        });
        return $this->RestResponse->viewData($json, 'json');
    }

    public function getObjectTemplate($type = 'templates')
    {
        $validTools = array('templates');
        if (!in_array($type, $validTools)) {
            throw new MethodNotAllowedException(__('Invalid type.'));
        }
        App::uses('EventGraphTool', 'Tools');
        $eventGraphTool = new EventGraphTool();

        $data = $this->request->is('post') ? $this->request->data : array();
        $eventGraphTool->construct_for_ref($this->Event->Object, $this->Auth->user());
        $json = $eventGraphTool->get_object_templates();

        array_walk_recursive($json, function (&$item, $key) {
            if (!mb_detect_encoding($item, 'utf-8', true)) {
                $item = utf8_encode($item);
            }
        });
        return $this->RestResponse->viewData($json, 'json');
    }

    public function viewGalaxyMatrix($scope_id, $galaxy_id, $scope='event', $disable_picking=false, $extended=false)
    {
        $this->loadModel('Galaxy');
        $mitreAttackGalaxyId = $this->Galaxy->getMitreAttackGalaxyId();
        if ($galaxy_id === 'mitre-attack') { // specific case for MITRE ATTACK matrix
            $galaxy_id = $mitreAttackGalaxyId;
        }

        $matrixData = $this->Galaxy->getMatrix($this->Auth->user(), $galaxy_id); // throws exception if matrix not found

        $local = !empty($this->params['named']['local']);
        $this->set('local', $local);

        $tabs = $matrixData['tabs'];
        $matrixTags = $matrixData['matrixTags'];
        $killChainOrders = $matrixData['killChain'];
        $instanceUUID = $matrixData['instance-uuid'];

        if ($scope == 'event') {
            $eventId = $scope_id;
        } elseif ($scope == 'attribute') {
            if ($scope_id == 'selected') {
                if (empty($this->params['named']['eventid'])) {
                    throw new Exception("Invalid Event.");
                }
                $eventId = $this->params['named']['eventid'];
            } else {
                $attribute = $this->Event->Attribute->fetchAttributes($this->Auth->user(), array(
                    'conditions' => array('Attribute.id' => $scope_id),
                    'fields' => array('event_id'),
                    'flatten' => 1,
                ));
                if (empty($attribute)) {
                    throw new Exception("Invalid Attribute.");
                }
                $attribute = $attribute[0];
                $eventId = $attribute['Attribute']['event_id'];
            }
        } elseif ($scope == 'tag_collection') {
            $eventId = 0; // no event_id for tag_collection, consider all events
        } else {
            throw new Exception("Invalid options.");
        }

        if ($scope !== 'tag_collection') {
            $event = $this->Event->fetchEvent($this->Auth->user(), array('eventid' => $eventId, 'metadata' => true, 'extended' => $extended));
            if (empty($event)) {
                throw new NotFoundException(__('Event not found or you are not authorised to view it.'));
            }
            if ($extended) {
                $eventIds = array();
                $eventIds[] = $eventId;
                foreach ($event[0]['Event']['extensionEvents'] as $extensionEvent) {
                    $eventIds[] = $extensionEvent['id'];
                }
                $eventId = $eventIds;
            }
            $scoresDataAttr = $this->Event->Attribute->AttributeTag->getTagScores($this->Auth->user(), $eventId, $matrixTags);
            $scoresDataEvent = $this->Event->EventTag->getTagScores($eventId, $matrixTags);
            $maxScore = 0;
            $scoresData = array();
            foreach (array_keys($scoresDataAttr['scores'] + $scoresDataEvent['scores']) as $key) {
                $sum = (isset($scoresDataAttr['scores'][$key]) ? $scoresDataAttr['scores'][$key] : 0) + (isset($scoresDataEvent['scores'][$key]) ? $scoresDataEvent['scores'][$key] : 0);
                $scoresData[$key] = $sum;
                $maxScore = max($maxScore, $sum);
            }
            $scores = $scoresData;
        } else {
            $scores = $scoresData = array();
        }
        // FIXME: temporary fix: add the score of deprecated mitre galaxies to the new one (for the stats)
        if ($matrixData['galaxy']['id'] == $mitreAttackGalaxyId) {
            $mergedScore = array();
            foreach ($scoresData as $tag => $v) {
                $predicateValue = explode(':', $tag, 2)[1];
                $predicateValue = explode('=', $predicateValue, 2);
                $predicate = $predicateValue[0];
                $clusterValue = $predicateValue[1];
                $mappedTag = '';
                $mappingWithoutExternalId = array();
                if ($predicate == 'mitre-attack-pattern') {
                    $mappedTag = $tag;
                    $name = explode(" ", $tag);
                    $name = join(" ", array_slice($name, 0, -2)); // remove " - external_id"
                    $mappingWithoutExternalId[$name] = $tag;
                } else {
                    $name = explode(" ", $clusterValue);
                    $name = join(" ", array_slice($name, 0, -2)); // remove " - external_id"
                    if (isset($mappingWithoutExternalId[$name])) {
                        $mappedTag = $mappingWithoutExternalId[$name];
                    } else {
                        $adjustedTagName = $this->Galaxy->GalaxyCluster->find('list', array(
                            'group' => array('GalaxyCluster.id', 'GalaxyCluster.tag_name'),
                            'conditions' => array('GalaxyCluster.tag_name LIKE' => 'misp-galaxy:mitre-attack-pattern=' . $name . '% T%'),
                            'fields' => array('GalaxyCluster.tag_name')
                        ));
                        $adjustedTagName = array_values($adjustedTagName)[0];
                        $mappingWithoutExternalId[$name] = $adjustedTagName;
                        $mappedTag = $mappingWithoutExternalId[$name];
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
            return $this->RestResponse->viewData($json, 'json');
        }

        if (!$this->request->is('ajax')) {
            throw new MethodNotAllowedException(__('Invalid method.'));
        }

        App::uses('ColourGradientTool', 'Tools');
        $gradientTool = new ColourGradientTool();
        $colours = $gradientTool->createGradientFromValues($scores);
        $this->set('galaxy_id', $galaxy_id);
        $this->set('eventId', $eventId);
        $this->set('extended', $extended);
        $this->set('target_type', $scope);
        $this->set('columnOrders', $killChainOrders);
        $this->set('tabs', $tabs);
        $this->set('scores', $scores);
        $this->set('maxScore', $maxScore);
        if (!empty($colours)) {
            $this->set('colours', $colours['mapping']);
            $this->set('interpolation', $colours['interpolation']);
        }
        $this->set('pickingMode', !$disable_picking);
        $this->set('target_id', $scope_id);
        if ($matrixData['galaxy']['id'] == $mitreAttackGalaxyId) {
            $this->set('defaultTabName', 'attack-enterprise');
            $this->set('removeTrailing', 2);
        }
        $matrixGalaxies = $this->Galaxy->getAllowedMatrixGalaxies($this->Auth->user());
        $this->set('matrixGalaxies', $matrixGalaxies);

        $this->render('/Elements/view_galaxy_matrix');
    }

    // expects a model ID, model type, the module to be used (optional) and the type of enrichment (optional)
    public function queryEnrichment($id, $module = false, $type = 'Enrichment', $model = 'Attribute')
    {
        if (!Configure::read('Plugin.' . $type . '_services_enable')) {
            throw new MethodNotAllowedException(__('%s services are not enabled.', $type));
        }
        $this->loadModel('Module');

        if (!$this->Module->canUse($this->Auth->user(), 'Enrichment', ['name' => $module])) {
            throw new MethodNotAllowedException('Module not found or not available.');
        }

        if (!in_array($model, array('Attribute', 'ShadowAttribute', 'Object', 'Event'))) {
            throw new MethodNotAllowedException(__('Invalid model.'));
        }

        $enabledModules = $this->Module->getEnabledModules($this->Auth->user(), false, $type);

        if (!is_array($enabledModules) || empty($enabledModules)) {
            throw new MethodNotAllowedException(__('No valid %s options found for this %s.', $type, strtolower($model)));
        }

        if ($model === 'Attribute' || $model === 'ShadowAttribute') {
            $attribute = $this->Event->Attribute->fetchAttributes($this->Auth->user(), [
                'conditions' => [
                    'Attribute.id' => $id
                ],
                'flatten' => 1,
                'includeEventTags' => 1,
                'contain' => ['Event' => ['fields' => ['distribution', 'sharing_group_id']]],
            ]);
            if (empty($attribute)) {
                throw new MethodNotAllowedException(__('Attribute not found or you are not authorised to see it.'));
            }
        }

        if ($model === 'Object') {
            // Unlike fetchAttributes(), fetchObjects() honours this field list
            // literally - the enrichment result view and its side menu need the
            // event's identity (id, uuid, ownership) on top of the distribution.
            $object = $this->Event->Object->fetchObjects($this->Auth->user(), [
                'conditions' => [
                    'Object.id' => $id
                ],
                'flatten' => 1,
                'includeEventTags' => 1,
                'contain' => ['Event' => ['fields' => [
                    'id', 'uuid', 'info', 'user_id', 'org_id', 'orgc_id', 'distribution', 'sharing_group_id'
                ]]],
            ]);
            if (empty($object)) {
                throw new MethodNotAllowedException(__('Object not found or you are not authorised to see it.'));
            }
        }

        // Overmind renders the whole expansion flow inside a modal:
        // - the module choice step is loaded via openModal without a module
        //   (module === '0'/false) -> render the themed enrichmentChoice fragment.
        // - picking a module re-fetches this action WITH a module over ajax, which
        //   must render the results screen as a body-only fragment (layout = false).
        $overmindModal = $this->request->is('ajax') && $this->theme === 'Overmind';
        $isEnrichmentChoiceStep = $module === false || $module === null || $module === '' || $module === '0' || $module === 0;

        if ($this->request->is('ajax') && $isEnrichmentChoiceStep) {
            $modules = [];

            if ($model === 'Attribute' || $model === 'ShadowAttribute') {
                foreach ($enabledModules['modules'] as $module) {
                    if (in_array($attribute[0]['Attribute']['type'], $module['mispattributes']['input'])) {
                        $modules[] = array('name' => $module['name'], 'description' => $module['meta']['description']);
                    }
                }
            }

            if ($model === 'Object') {
                foreach ($enabledModules['modules'] as $module) {
                    if (
                        in_array($object[0]['Object']['name'], $module['mispattributes']['input']) ||
                        in_array($object[0]['Object']['uuid'], $module['mispattributes']['input'])
                    ) {
                        $modules[] = array('name' => $module['name'], 'description' => $module['meta']['description']);
                    }
                }
            }

            $this->set('id', $id);
            $this->set('modules', $modules);
            $this->set('type', $type);
            $this->set('model', $model);
            $this->render('ajax/enrichmentChoice');
        } else {
            if ($overmindModal) {
                $this->layout = false;
            }
            // For the themed result view (allow the "Back" button to re-opens the module choice )
            $this->set('type', $type);
            $this->set('model', $model);
            $this->set('sourceId', $id);
            $extensionImport = null;
            if ($type === 'Enrichment' && ($model === 'Attribute' || $model === 'Object')) {
                $eventId = $model === 'Object' ? $object[0]['Object']['event_id'] : $attribute[0]['Attribute']['event_id'];
                $extensionImport = $this->__extensionImportChoice($model, $id, $eventId);
            }
            $this->set('extensionImport', $extensionImport);
            if ($extensionImport !== null) {
                $threatLevels = array_column($this->Event->ThreatLevel->find('all', ['recursive' => -1]), 'ThreatLevel');
                $this->set('threatLevels', array_column($threatLevels, 'name', 'id'));
                $this->set('analysisLevels', $this->Event->analysisLevels);
            }
            $options = [];
            $format = 'simplified';
            $moduleFound = false;
            foreach ($enabledModules['modules'] as $temp) {
                if ($temp['name'] == $module) {
                    $moduleFound = true;
                    $format = !empty($temp['mispattributes']['format']) ? $temp['mispattributes']['format'] : 'simplified';
                    $options = $this->Module->getModuleConfig($temp, $type, $this->Auth->user());
                    break;
                }
            }
            if (!$moduleFound) {
                throw new MethodNotAllowedException(__('Module not found or not available.'));
            }
            $distributions = $this->Event->Attribute->distributionLevels;
            $sgs = $this->Event->SharingGroup->fetchAllAuthorised($this->Auth->user(), 'name', 1);
            if (empty($sgs)) {
                unset($distributions[4]);
            }
            $this->set('distributions', $distributions);
            $this->set('sgs', $sgs);
            $this->set('title_for_layout', __('Enrichment Results'));
            $this->set('title', __('Enrichment Results'));
            if ($format == 'misp_standard') {
                if ($model === 'Attribute' || $model === 'ShadowAttribute') {
                    $this->__queryEnrichment($attribute, $module, $options, $type);
                }

                if ($model === 'Object') {
                    $this->__queryObjectEnrichment($object, $module, $options, $type);
                }
            } else {
                $this->__queryOldEnrichment($attribute, $module, $options, $type);
            }
        }
    }

    private function __queryEnrichment($attribute, $module, $options, $type)
    {
        if ($this->Event->Attribute->typeIsAttachment($attribute[0]['Attribute']['type'])) {
            $attribute[0]['Attribute']['data'] = $this->Event->Attribute->base64EncodeAttachment($attribute[0]['Attribute']);
        }
        $event_id = $attribute[0]['Event']['id'];
        $data = array('module' => $module, 'attribute' => $attribute[0]['Attribute'], 'event_id' => $event_id);
        if (!empty($options)) {
            $data['config'] = $options;
        }
        $result = $this->Module->queryModuleServer($data, false, $type, false, $attribute[0]);
        if (!$result) {
            throw new InternalErrorException(__('%s service not reachable.', $type));
        }
        if (isset($result['error'])) {
            // On an Overmind modal (ajax) a session flash would only surface on the
            // next full page load; the error is shown inside the modal instead.
            if (!($this->request->is('ajax') && $this->theme === 'Overmind')) {
                $this->Flash->error($result['error']);
            }
        }
        if (!is_array($result)) {
            throw new Exception($result);
        }
        $event = $this->Event->handleMispFormatFromModuleResult($result);
        if (empty($event['Attribute']) && empty($event['Object'])) {
            $this->__handleSimplifiedFormat($attribute, $module, $options, $result, $type);
        } else {
            $importComment = !empty($result['comment']) ? $result['comment'] : $attribute[0]['Attribute']['value'] . __(': Enriched via the ') . $module . ($type != 'Enrichment' ? ' ' . $type : '')  . ' module';
            $this->set('importComment', $importComment);
            $event['Event'] = $attribute[0]['Event'];
            $org_name = $this->Event->Orgc->find('first', array(
                'conditions' => array('Orgc.id' => $event['Event']['orgc_id']),
                'fields' => array('Orgc.name')
            ));
            $event['Event']['orgc_name'] = $org_name['Orgc']['name'];
            if ($attribute[0]['Object']['id']) {
                $object_id = $attribute[0]['Object']['id'];
                $initial_object = $this->Event->fetchInitialObject($event_id, $object_id);
                if (!empty($initial_object)) {
                    $event['initialObject'] = $initial_object;
                }
            }
            $this->set('event', $event);
            $this->set('menuItem', 'enrichmentResults');
            $this->set('title_for_layout', __('Enrichment Results'));
            $this->set('title', __('Enrichment Results'));
            $this->render('resolved_misp_format');
        }
    }

    private function __queryObjectEnrichment($object, $module, $options, $type)
    {
        $object[0]['Object']['Attribute'] = $object[0]['Attribute'];
        foreach($object[0]['Object']['Attribute'] as &$attribute) {
            if ($this->Event->Attribute->typeIsAttachment($attribute['type'])) {
                $attribute['data'] = $this->Event->Attribute->base64EncodeAttachment($attribute);
            }
        }

        $event_id = $object[0]['Event']['id'];
        $data = array('module' => $module, 'object' => $object[0]['Object'], 'event_id' => $event_id);
        if (!empty($options)) {
            $data['config'] = $options;
        }
        $result = $this->Module->queryModuleServer($data, false, $type, false, $object[0]);
        if (!$result) {
            throw new InternalErrorException(__('%s service not reachable.', $type));
        }
        if (isset($result['error'])) {
            //Don't show flash message for Overmind, message will be shown inside the modal instead.
            if (!($this->request->is('ajax') && $this->theme === 'Overmind')) {
                $this->Flash->error($result['error']);
            }
        }
        if (!is_array($result)) {
            throw new Exception($result);
        }
        $event = $this->Event->handleMispFormatFromModuleResult($result);
        if (empty($event['Attribute']) && empty($event['Object'])) {
            throw new NotImplementedException(__('No Attribute or Object returned by the module.'));
        } else {
            $importComment = !empty($result['comment']) ? $result['comment'] : $object[0]['Object']['name'] . __(': Enriched via the ') . $module . ($type != 'Enrichment' ? ' ' . $type : '')  . ' module';
            $this->set('importComment', $importComment);
            $event['Event'] = $object[0]['Event'];
            $org_name = $this->Event->Orgc->find('first', array(
                'conditions' => array('Orgc.id' => $event['Event']['orgc_id']),
                'fields' => array('Orgc.name')
            ));
            $event['Event']['orgc_name'] = $org_name['Orgc']['name'];
            if (!empty($object[0]['Object']['id'])) {
                $object_id = $object[0]['Object']['id'];
                $initial_object = $this->Event->fetchInitialObject($event_id, $object_id);
                if (!empty($initial_object)) {
                    $event['initialObject'] = $initial_object;
                }
            }
            $this->set('event', $event);
            $this->set('menuItem', 'enrichmentResults');
            $this->set('title_for_layout', __('Enrichment Results'));
            $this->set('title', __('Enrichment Results'));
            $this->render('resolved_misp_format');
        }
    }

    private function __queryOldEnrichment($attribute, $module, $options, $type)
    {
        $data = array('module' => $module, $attribute[0]['Attribute']['type'] => $attribute[0]['Attribute']['value'], 'event_id' => $attribute[0]['Attribute']['event_id'], 'attribute_uuid' => $attribute[0]['Attribute']['uuid']);
        if ($this->Event->Attribute->typeIsAttachment($attribute[0]['Attribute']['type'])) {
            $data['data'] = $this->Event->Attribute->base64EncodeAttachment($attribute[0]['Attribute']);
        }
        if (!empty($options)) {
            $data['config'] = $options;
        }
        $result = $this->Module->queryModuleServer($data, false, $type, false, $attribute[0]);
        if (!$result) {
            throw new InternalErrorException(__('%s service not reachable.', $type));
        }
        if (isset($result['error'])) {
            // On an Overmind modal (ajax) a session flash would only surface on the
            // next full page load; the error is shown inside the modal instead.
            if (!($this->request->is('ajax') && $this->theme === 'Overmind')) {
                $this->Flash->error($result['error']);
            }
        }
        if (!is_array($result)) {
            throw new Exception($result);
        }
        $this->__handleSimplifiedFormat($attribute, $module, $options, $result, $type);
    }

    private function __handleSimplifiedFormat($attribute, $module, $options, $result, $type, $event = false)
    {
        $moduleError = (is_array($result) && isset($result['error'])) ? $result['error'] : null;

        $resultArray = $this->Event->handleModuleResult($result, $attribute[0]['Attribute']['event_id']);
        if (!empty($result['comment'])) {
            $importComment = $result['comment'];
        } else {
            $importComment = $attribute[0]['Attribute']['value'] . __(': Enriched via the %s', $module) . ($type != 'Enrichment' ? ' ' . $type : '')  . ' module';
        }
        $typeCategoryMapping = array();
        foreach ($this->Event->Attribute->categoryDefinitions as $k => $cat) {
            // Use $typeName, not $type because it is reused below for the "Back" URL.
            foreach ($cat['types'] as $typeName) {
                $typeCategoryMapping[$typeName][$k] = $k;
            }
        }
        $this->Event->Attribute->fetchRelated($this->Auth->user(), $resultArray);
        foreach ($resultArray as $key => $result) {
            if (isset($result['data'])) {
                App::uses('FileAccessTool', 'Tools');
                $tmpdir = Configure::read('MISP.tmpdir') ? Configure::read('MISP.tmpdir') : '/tmp';
                $tempFile = FileAccessTool::createTempFile($tmpdir, $prefix = 'MISP');
                FileAccessTool::writeToFile($tempFile, $result['data']);
                $resultArray[$key]['data'] = basename($tempFile) . '|' . filesize($tempFile);
            }
        }
        $this->set('type', $type);
        if (!$event){
            $this->set('event', array('Event' => $attribute[0]['Event']));
        }
        $this->set('resultArray', $resultArray);
        $this->set('typeDefinitions', $this->Event->Attribute->typeDefinitions);
        $this->set('typeCategoryMapping', $typeCategoryMapping);
        $this->set('defaultAttributeDistribution', $this->Event->Attribute->defaultDistribution());
        $this->set('importComment', $importComment);
        if ($this->request->is('ajax') && $this->theme === 'Overmind') {
            $this->layout = false;
            $this->set('proposals', false);
            $this->set('missingTldLists', []);
            $this->set('moduleError', $moduleError);
            $this->set('backPath', '/events/queryEnrichment/' . $attribute[0]['Attribute']['id'] . '/0/' . $type . '/Attribute');
            $this->render('freetext_resolution');
        } else {
            $this->render('resolved_attributes');
        }
    }

    public function handleModuleResults($id)
    {
        if (!$this->request->is('post')) {
            throw new MethodNotAllowedException('This endpoint requires a POST request.');
        }
        $event = $this->Event->fetchSimpleEvent($this->Auth->user(), $id);
        if (!$event) {
            throw new NotFoundException(__('Invalid event.'));
        }
        if (isset($this->request->data['Event']['extension'])) {
            $fields = $this->request->data['Event'];
            $resolved = $this->__jsonField($fields['JsonObject'] ?? null);
            if (!is_array($resolved)) {
                return $this->__extensionImportRefused(400, ['JsonObject' => __('The results to import are missing.')]);
            }
            $comment = is_string($fields['default_comment'] ?? null) ? $fields['default_comment'] : '';
            return $this->__importIntoExtension($event, $fields, function (array $origin, $targetId) use ($resolved, $comment) {
                return $this->Event->saveModuleResultsIntoExtension($this->Auth->user(), $origin, $targetId, $resolved, $comment);
            });
        }
        if (!$this->__canModifyEvent($event)) {
            throw new ForbiddenException(__('You don\'t have permission to do that.'));
        }

        $resolved_data = $this->_jsonDecode($this->request->data['Event']['JsonObject']);
        $data = $this->_jsonDecode($this->request->data['Event']['data']);
        if (!empty($data['initialObject'])) {
            $resolved_data['initialObject'] = $data['initialObject'];
        }
        unset($data);
        $default_comment = $this->request->data['Event']['default_comment'];
        $flashMessage = $this->Event->processModuleResultsDataRouter($this->Auth->user(), $resolved_data, $event['Event']['id'], $default_comment);
        $this->Flash->info($flashMessage);

        if ($this->request->is('ajax')) {
            return $this->RestResponse->viewData($flashMessage, $this->response->type());
        } else {
            $this->redirect(array('controller' => 'events', 'action' => 'view', $event['Event']['id']));
        }
    }

    /**
     * What the results screen offers as the place the results go, when they
     * go to the user's organisation's extension of the event: unless the
     * event is the user's organisation's and the user may modify it.
     *
     * @param string $model Attribute or Object
     * @param int $id What was enriched
     * @param int $eventId The event it is in
     * @return array|null See Event::extensionImportChoice(); null when the
     *   results go to the event itself
     */
    private function __extensionImportChoice($model, $id, $eventId)
    {
        $user = $this->Auth->user();
        $event = $this->Event->fetchSimpleEvent($user, $eventId);
        if (empty($event) || ((int)$event['Event']['orgc_id'] === (int)$user['org_id'] && $this->__canModifyEvent($event))) {
            return null;
        }
        $extendedIds = $this->request->params['named']['extendedIds'] ?? '';
        $mergedIds = array_values(array_filter(array_map('intval', explode(',', (string)$extendedIds))));
        try {
            return $this->Event->extensionImportChoice(
                $user,
                ['model' => $model, 'id' => $id],
                function (array $candidate) use ($user) {
                    return $this->ACL->canModifyEvent($user, $candidate);
                },
                $this->__mayTagOwnEvent($user),
                $mergedIds
            );
        } catch (NotFoundException $e) {
            return null;
        }
    }

    /**
     * Whether the user may tag an event they created, as a new extension is
     * and a candidate they may modify counts as.
     *
     * @param array $user
     * @return bool
     */
    private function __mayTagOwnEvent(array $user)
    {
        return $this->ACL->canModifyTag($user, ['Event' => [
            'id' => 0,
            'org_id' => $user['org_id'],
            'orgc_id' => $user['org_id'],
            'user_id' => $user['id'],
            'protected' => false,
        ]]);
    }

    /**
     * Save an enrichment's results into the user's organisation's extension
     * of $base, an existing one or one created for them, and say what became
     * of each. A new extension that received nothing is deleted again.
     *
     * @param array $base The event the results came from, as the user sees it
     * @param array $fields `extension` (new, or an id or uuid),
     *   `extension_event`, `extension_tags`, `origin`
     * @param callable $save Given the origin and the extension's id, saves the
     *   results and returns the outcome
     * @return CakeResponse
     * @throws Exception
     */
    private function __importIntoExtension(array $base, array $fields, callable $save)
    {
        $user = $this->Auth->user();
        if (empty($user['Role']['perm_add'])) {
            return $this->__extensionImportRefused(403, ['extension' => __('You do not have permission to add events.')]);
        }
        $origin = $this->__jsonField($fields['origin'] ?? null);
        if (!is_array($origin)) {
            return $this->__extensionImportRefused(400, ['origin' => __('Name the attribute or object that was enriched.')]);
        }
        try {
            $source = $this->Event->extensionEnrichmentOrigin($user, $origin);
        } catch (NotFoundException $e) {
            return $this->__extensionImportRefused(404, ['origin' => $e->getMessage()]);
        }
        if ((int)$source['event']['id'] !== (int)$base['Event']['id']) {
            return $this->__extensionImportRefused(400, ['origin' => __('The enriched attribute or object is not in this event.')]);
        }

        $tagNames = $this->__jsonField($fields['extension_tags'] ?? null, []);
        if (!is_array($tagNames) || count(array_filter($tagNames, 'is_string')) !== count($tagNames)) {
            return $this->__extensionImportRefused(400, ['extension_tags' => __('Give a list of tag names.')]);
        }
        $tagNames = array_values(array_unique($tagNames));
        if (!empty($tagNames)) {
            $offered = $this->Event->extendedEventTags($user);
            if ($offered === null) {
                return $this->__extensionImportRefused(400, ['extension_tags' => __('The %s taxonomy is not enabled.', Event::EXTENDED_EVENT_TAXONOMY)]);
            }
            $known = array_flip(array_map('mb_strtolower', array_column($offered, 'name')));
            $unknown = array_filter($tagNames, function ($name) use ($known) {
                return !isset($known[mb_strtolower($name)]);
            });
            if (!empty($unknown)) {
                return $this->__extensionImportRefused(400, ['extension_tags' => __('Not a tag of the %s taxonomy you may set: %s', Event::EXTENDED_EVENT_TAXONOMY, implode(', ', $unknown))]);
            }
            if (!$this->__mayTagOwnEvent($user)) {
                return $this->__extensionImportRefused(403, ['extension_tags' => __('You do not have permission to tag events.')]);
            }
        }

        $choice = $fields['extension'];
        $created = false;
        if ($choice === 'new') {
            $eventFields = $this->__jsonField($fields['extension_event'] ?? null, []);
            if (!is_array($eventFields)) {
                return $this->__extensionImportRefused(400, ['extension_event' => __('Give the new extension\'s fields as an object.')]);
            }
            $result = $this->Event->createEnrichmentExtension($user, $source['event'], $eventFields);
            if (isset($result['errors'])) {
                return $this->__extensionImportRefused(400, $result['errors']);
            }
            $target = $this->Event->fetchSimpleEvent($user, $result['id']);
            if (empty($target)) {
                throw new InternalErrorException(__('The new extension could not be read back.'));
            }
            $created = true;
        } else {
            $target = is_scalar($choice) ? $this->Event->fetchSimpleEvent($user, (string)$choice) : null;
            if (empty($target)) {
                return $this->__extensionImportRefused(404, ['extension' => __('Invalid extension.')]);
            }
            if (strtolower((string)$target['Event']['extends_uuid']) !== strtolower($base['Event']['uuid'])
                || (int)$target['Event']['orgc_id'] !== (int)$user['org_id']
            ) {
                return $this->__extensionImportRefused(403, ['extension' => __('The target is not your organisation\'s extension of this event.')]);
            }
            if (!$this->__canModifyEvent($target) || (!empty($tagNames) && !$this->ACL->canModifyTag($user, $target))) {
                return $this->__extensionImportRefused(403, ['extension' => __('You don\'t have permission to modify this extension.')]);
            }
        }

        $targetId = (int)$target['Event']['id'];
        $this->Event->insertLock($user, $targetId);
        try {
            $outcome = $save($origin, $targetId);
        } catch (Exception $e) {
            if ($created) {
                $this->__dropNewExtension($target);
            }
            throw $e;
        }
        $tags = ['added' => [], 'present' => [], 'refused' => []];
        $extension = ['id' => $targetId, 'uuid' => $target['Event']['uuid'], 'info' => $target['Event']['info'], 'created' => $created];
        if ($created && $outcome['counts']['saved'] === 0) {
            $this->__dropNewExtension($target);
            $outcome['event_id'] = null;
            $extension = null;
        } elseif (!empty($tagNames)) {
            $tags = $this->Event->attachExtensionTags($user, $target, $tagNames);
        }
        return $this->RestResponse->viewData([
            'extension' => $extension,
            'base_event_id' => (int)$base['Event']['id'],
            'outcome' => $outcome,
            'tags' => $tags,
        ], 'json');
    }

    /**
     * @param array $event A new extension nothing was saved into
     */
    private function __dropNewExtension(array $event)
    {
        $this->Event->skipBlocklist = true;
        $this->Event->quickDelete($event);
        $this->Event->skipBlocklist = null;
    }

    /**
     * @param int $status
     * @param array $errors By field
     * @return CakeResponse
     */
    private function __extensionImportRefused($status, array $errors)
    {
        return new CakeResponse([
            'body' => json_encode(['saved' => false, 'errors' => $errors]),
            'status' => $status,
            'type' => 'json',
        ]);
    }

    /**
     * @param mixed $value A JSON string, as a form posts it, or the value
     * @param mixed $absent What a missing or empty value stands for
     * @return mixed The value; false for a malformed string
     */
    private function __jsonField($value, $absent = null)
    {
        if ($value === null || (is_string($value) && trim($value) === '')) {
            return $absent;
        }
        if (!is_string($value)) {
            return $value;
        }
        $decoded = json_decode($value, true);
        return json_last_error() === JSON_ERROR_NONE ? $decoded : false;
    }

    /**
     * Write the enrichment results the Pivot Explorer landed into this event,
     * and say per uuid what became of each one.
     */
    public function saveEnrichment($id)
    {
        if (!$this->request->is('post')) {
            throw new MethodNotAllowedException('This endpoint requires a POST request.');
        }
        $event = $this->Event->fetchSimpleEvent($this->Auth->user(), $id);
        if (!$event) {
            throw new NotFoundException(__('Invalid event.'));
        }
        if (!$this->__canModifyEvent($event)) {
            throw new ForbiddenException(__('You don\'t have permission to do that.'));
        }
        $data = is_array($this->request->data) ? $this->request->data : [];
        $saved = $this->Event->saveEnrichmentResults($this->Auth->user(), $event, $data);
        return $this->RestResponse->viewData($saved, 'json');
    }

    public function importModule($moduleName, $eventId)
    {
        $event = $this->Event->fetchSimpleEvent($this->Auth->user(), $eventId);
        if (!$event) {
            throw new NotFoundException(__('Invalid event.'));
        }
        $mayModify = $this->__canModifyEvent($event);
        $eventId = $event['Event']['id'];

        // Overmind
        if ($this->request->is('ajax')) {
            $this->layout = false;
        }
        $overmindModal = $this->request->is('ajax') && $this->theme === 'Overmind';

        $this->loadModel('Module');
        $module = $this->Module->getEnabledModule($moduleName, 'Import', $this->Auth->user());
        if (!is_array($module)) {
            throw new MethodNotAllowedException($module);
        }
        if (!isset($module['mispattributes']['inputSource'])) {
            $module['mispattributes']['inputSource'] = array('paste');
        }
        if ($this->request->is('post')) {
            $requestData = $this->request->data['Event'];
            $fail = false;
            $modulePayload = array(
                'module' => $module['name'],
                'event_id' => $eventId,
            );
            $config = $this->Module->getModuleConfig($module, 'Import', $this->Auth->user());
            if (!empty($config)) {
                $modulePayload['config'] = $config;
            }
            if ($moduleName === 'csvimport') {
                if (empty($requestData['config']['header']) && $requestData['config']['has_header'] === '1') {
                    $requestData['config']['header'] = ' ';
                }
                if (empty($requestData['config']['special_delimiter'])) {
                    $requestData['config']['special_delimiter'] = ' ';
                }
            }
            if (isset($module['mispattributes']['userConfig'])) {
                foreach ($module['mispattributes']['userConfig'] as $configName => $config) {
                    if (!$fail) {
                        if (empty($requestData['config'][$configName]) && empty($config['required'])) {
                            continue;
                        }
                        if (isset($config['validation'])) {
                            if ($config['validation'] === '0' && $config['type'] == 'String') {
                                $validation = true;
                            }
                        } else {
                            $validationMethod = Module::CONFIG_TYPES[$config['type']]['validation'];
                            $validation = $this->Module->{$validationMethod}($requestData['config'][$configName]);
                        }
                        if ($validation !== true) {
                            $fail = ucfirst($configName) . ': ' . $validation;
                        } else {
                            if (isset($config['regex']) && !empty($config['regex'])) {
                                $fail = preg_match($config['regex'], $requestData['config'][$configName]) ? false : ucfirst($configName) . ': ' . 'Invalid setting' . ($config['errorMessage'] ? ' - ' . $config['errorMessage'] : '');
                                if (!empty($fail)) {
                                    $modulePayload['config'][$configName] = $requestData['config'][$configName];
                                }
                            } else {
                                $modulePayload['config'][$configName] = $requestData['config'][$configName];
                            }
                        }
                    }
                }
            }
            if (!$fail) {
                if (!empty($module['mispattributes']['inputSource'])) {
                    if (!isset($requestData['source'])) {
                        if (in_array('paste', $module['mispattributes']['inputSource'])) {
                            $requestData['source'] = '0';
                        } else {
                            $requestData['source'] = '1';
                        }
                    }
                    if ($requestData['source'] == '1') {
                        if (isset($requestData['data'])) {
                            $modulePayload['data'] = base64_decode($requestData['data']);
                        } elseif (empty($requestData['fileupload'])) {
                            $fail = __('Invalid file upload.');
                        } else {
                            $fileupload = $requestData['fileupload'];
                            if (
                                (
                                    !isset($fileupload['error']) || $fileupload['error'] == 0
                                ) &&
                                (
                                    !empty($fileupload['tmp_name']) &&
                                    $fileupload['tmp_name'] != 'none'
                                ) && 
                                is_uploaded_file($fileupload['tmp_name'])
                            ) {
                                $filename = basename($fileupload['name']);
                                $modulePayload['data'] = FileAccessTool::readAndDelete($fileupload['tmp_name']);
                            } else {
                                $fail = __('Invalid file upload.');
                            }
                        }
                    } else {
                        $modulePayload['data'] = $requestData['paste'];
                    }
                } else {
                    $modulePayload['data'] = '';
                }
                if (!$fail) {
                    $modulePayload['data'] = JsonTool::base64Encode($modulePayload['data']);
                    if (!empty($filename)) {
                        $modulePayload['filename'] = $filename;
                    }
                    $result = $this->Module->queryModuleServer($modulePayload, false, $moduleFamily = 'Import');
                    if (!$result) {
                        throw new InternalErrorException(__('Import service not reachable.'));
                    }
                    $moduleError = isset($result['error']) ? $result['error'] : null;
                    if ($moduleError !== null && !$overmindModal) {
                        $this->Flash->error($moduleError);
                    }
                    if (!is_array($result)) {
                        throw new Exception($result);
                    }
                    $importComment = !empty($result['comment']) ? $result['comment'] : 'Enriched via the ' . $module['name'] . ' module';
                    $this->set('backPath', '/events/populateFrom/' . $eventId . '?module=' . urlencode($module['name']));
                    if (!empty($module['mispattributes']['format']) && $module['mispattributes']['format'] === 'misp_standard') {
                        // TODO: route non-modifiers through proposals to match __pushFreetext().
                        if (!$mayModify) {
                            throw new ForbiddenException(__('You don\'t have permission to do that.'));
                        }
                        $resolvedEvent = $this->Event->handleMispFormatFromModuleResult($result);
                        $resolvedEvent['Event'] = $event['Event'];
                        if ($this->_isRest()) {
                            $this->Event->processModuleResultsDataRouter($this->Auth->user(), $resolvedEvent, $eventId, $importComment);
                            return $this->RestResponse->viewData($resolvedEvent, $this->response->type());
                        }
                        $this->set('event', $resolvedEvent);
                        $this->set('menuItem', 'importResults');
                        $this->set('type', 'Import');
                        $this->set('emptyMessage', $moduleError);
                        $render_name = 'resolved_misp_format';
                    } else {
                        $resultArray = $this->Event->handleModuleResult($result, $eventId);
                        if ($this->_isRest()) {
                            return $this->__pushFreetext(
                                $resultArray,
                                $event,
                                false,
                                false,
                                'soft'
                            );
                        }
                        $typeCategoryMapping = array();
                        foreach ($this->Event->Attribute->categoryDefinitions as $k => $cat) {
                            foreach ($cat['types'] as $type) {
                                $typeCategoryMapping[$type][$k] = $k;
                            }
                        }
                        $this->Event->Attribute->fetchRelated($this->Auth->user(), $resultArray);
                        $this->set('event', $event);
                        $this->set('resultArray', $resultArray);
                        $this->set('typeDefinitions', $this->Event->Attribute->typeDefinitions);
                        $this->set('typeCategoryMapping', $typeCategoryMapping);
                        $this->set('defaultAttributeDistribution', $this->Event->Attribute->defaultDistribution());
                        if ($this->theme === 'Overmind') {
                            $this->set('proposals', !$mayModify);
                            $this->set('missingTldLists', []);
                            $this->set('moduleError', $moduleError);
                            $this->set('eyebrow', __('Import module'));
                            $render_name = 'freetext_resolution';
                        } else {
                            $render_name = 'resolved_attributes';
                        }
                    }

                    $distributionData = $this->Event->Attribute->fetchDistributionData($this->Auth->user());
                    $this->set('distributions', $distributionData['levels']);
                    $this->set('sgs', $distributionData['sgs']);
                    $this->set('title', __('Import Results'));
                    $this->set('title_for_layout', __('Import Results'));
                    $this->set('importComment', $importComment);
                    $this->render($render_name);
                }
            }
            if ($fail) {
                if ($overmindModal) {
                    $this->set('moduleError', $fail);
                } else {
                    $this->Flash->error($fail);
                }
            }
        }
        $this->set('configTypes', Module::CONFIG_TYPES);
        $this->set('module', $module);
        $this->set('eventId', $eventId);
        $this->set('event', $event);
        $this->set('mayModify', $mayModify);
    }

    public function exportModule($module, $id, $standard = false)
    {
        $result = $this->Event->export($this->Auth->user(), $module, array('eventid' => $id, 'standard' => $standard));
        $this->response->body(base64_decode($result['data']));
        $this->response->type($result['response']);
        $this->response->download('misp.event.' . $id . '.' . $module . '.export.' . $result['extension']);
        return $this->response;
    }

    public function recorrelateEvent($id)
    {
        $id = intval($id);
        if ($this->request->is('post')) {
            $this->Event->Attribute->Correlation->generateCorrelationRouter($id);
            $message = __('Event recorrelation started.');
            if ($this->_isRest()) {
                return $this->RestResponse->saveSuccessResponse('events', 'recorrelateEvent', $id, false, $message);
            } else {
                $this->Flash->success($message);
                $this->redirect($this->referer());
            }
        } else {
            $this->set('id', $id);
            $this->set('title', __('Recorrelate event'));
            $this->set(
                'question',
                __('Do you want to launch the recorrelation of the event? This will reprocess all attributes and may take a while.')
            );
            $this->set('actionName', __('Recorrelate event'));
            $this->layout = false;
            $this->render('/genericTemplates/confirm');
        }
    }

    public function toggleCorrelation($id)
    {
        if (!$this->_isSiteAdmin() && !Configure::read('MISP.allow_disabling_correlation')) {
            throw new MethodNotAllowedException(__('Disabling the correlation is not permitted on this instance.'));
        }
        $event = $this->Event->fetchSimpleEvent($this->Auth->user(), $id);
        if (empty($event)) {
            throw new NotFoundException(__('Invalid event'));
        }
        if (!$this->__canModifyEvent($event)) {
            throw new ForbiddenException(__('You don\'t have permission to do that.'));
        }
        if ($this->request->is('post')) {
            if ($event['Event']['disable_correlation']) {
                $event['Event']['disable_correlation'] = 0;
                $this->Event->save($event);
                $this->Event->Attribute->Correlation->generateCorrelation(false, $event['Event']['id']);
            } else {
                $event['Event']['disable_correlation'] = 1;
                $this->Event->save($event);
                $this->Event->Attribute->Correlation->purgeCorrelations($event['Event']['id']);
            }
            if ($this->_isRest()) {
                return $this->RestResponse->saveSuccessResponse('events', 'toggleCorrelation', $event['Event']['id'], false, 'Correlation ' . ($event['Event']['disable_correlation'] ? 'disabled' : 'enabled') . '.');
            } else {
                $this->Flash->success('Correlation ' . ($event['Event']['disable_correlation'] ? 'disabled' : 'enabled') . '.');
                $this->redirect(array('controller' => 'events', 'action' => 'view', $event['Event']['id']));
            }
        } else {
            $this->set('event', $event);
            $this->layout = false;
            $this->render('ajax/toggle_correlation');
        }
    }

    public function checkPublishedStatus($id)
    {
        $user = $this->_closeSession();
        $event = $this->Event->fetchSimpleEvent($user, $id, ['fields' => 'Event.published']);
        if (empty($event)) {
            throw new NotFoundException(__('Invalid event'));
        }
        return new CakeResponse(array('body' => $event['Event']['published'], 'status' => 200, 'type' => 'txt'));
    }
    // #TODO i18n
    public function pushEventToZMQ($id)
    {
        $id = $this->Toolbox->findIdByUuid($this->Event, $id);
        if (!$this->request->is('post') && !$this->_isRest()) {
            return $this->__renderPushConfirmation(
                $id,
                __('Publish event to ZMQ'),
                __('Are you sure you wish to republish the current event to the ZMQ channel?')
            );
        }
        if ($this->request->is('Post')) {
            if (Configure::read('Plugin.ZeroMQ_enable')) {
                $pubSubTool = $this->Event->getPubSubTool();
                $event = $this->Event->fetchEvent($this->Auth->user(), array('eventid' => $id, 'includeAllTags' => true));
                if (!empty($event)) {
                    $pubSubTool->publishEvent($event[0]);
                    $success = 1;
                    $message = 'Event published to ZMQ';
                } else {
                    $message = 'Invalid event.';
                }
            } else {
                $message = 'ZMQ event publishing not enabled.';
            }
        } else {
            $message = 'This functionality is only available via POST requests';
        }
        if ($this->_isRest()) {
            return $this->RestResponse->saveSuccessResponse('Events', 'pushEventToZMQ', $id, $this->response->type(), $message);
        } else {
            if (!empty($success)) {
                $this->Flash->success($message);
            } else {
                $this->Flash->error($message);
            }
            $this->redirect($this->referer());
        }
    }

    public function pushEventToKafka($id)
    {
        if (!$this->request->is('post') && !$this->_isRest()) {
            return $this->__renderPushConfirmation(
                $id,
                __('Publish event to Kafka'),
                __('Are you sure you wish to republish the current event to the Kafka topic?')
            );
        }
        if ($this->request->is('Post')) {
            $message = 'Kafka event publishing not enabled.';
            if (Configure::read('Plugin.Kafka_enable')) {
                $kafkaEventTopic = Configure::read('Plugin.Kafka_event_notifications_topic');
                $event = $this->Event->quickFetchEvent(array('eventid' => $id));
                if (Configure::read('Plugin.Kafka_event_notifications_enable') && !empty($kafkaEventTopic)) {
                    $kafkaPubTool = $this->Event->getKafkaPubTool();
                    if (!empty($event)) {
                        $kafkaPubTool->publishJson($kafkaEventTopic, $event, 'manual_publish');
                        $success = 1;
                        $message = 'Event published to Kafka';
                    } else {
                        $success = 0;
                        $message = 'Invalid event.';
                    }
                }
                $kafkaPubTopic = Configure::read('Plugin.Kafka_event_publish_notifications_topic');
                if (!empty($event['Event']['published']) && Configure::read('Plugin.Kafka_event_publish_notifications_enable') && !empty($kafkaPubTopic)) {
                    $kafkaPubTool = $this->Event->getKafkaPubTool();
                    $params = array('eventid' => $id, 'includeAllTags' => true);
                    if (Configure::read('Plugin.Kafka_include_attachments')) {
                        $params['includeAttachments'] = 1;
                    }
                    $event = $this->Event->fetchEvent($this->Auth->user(), $params);
                    if (!empty($event)) {
                        $kafkaPubTool->publishJson($kafkaPubTopic, $event[0], 'manual_publish');
                        if (!isset($success)) {
                            $success = 1;
                            $message = 'Event published to Kafka';
                        }
                    } else {
                        $success = 0;
                        $message = 'Invalid event.';
                    }
                }
            }
        } else {
            $message = 'This functionality is only available via POST requests';
        }
        if ($this->_isRest()) {
            return $this->RestResponse->saveSuccessResponse('Events', 'pushEventToKafka', $id, $this->response->type(), $message);
        } else {
            if (!empty($success)) {
                $this->Flash->success($message);
            } else {
                $this->Flash->error($message);
            }
            $this->redirect($this->referer());
        }
    }

    /**
     * The confirmation the Overmind event menu opens before a push to ZMQ or
     * Kafka, which only act on POST.
     *
     * @param int|string $id
     * @param string $title
     * @param string $question
     * @return void
     */
    private function __renderPushConfirmation($id, $title, $question)
    {
        $event = $this->Event->fetchSimpleEvent($this->Auth->user(), $id);
        if (empty($event)) {
            throw new NotFoundException(__('Invalid event.'));
        }
        $this->set('title', $title);
        $this->set('question', $question);
        $this->set('actionName', $title);
        $this->layout = false;
        $this->render('/genericTemplates/confirm');
    }

    public function runWorkflow($id)
    {
        $event = $this->Event->fetchSimpleEvent($this->Auth->user(), $id);
        if (empty($event)) {
            throw new MethodNotAllowedException(__('Invalid Event'));
        }
        if (!$this->__canModifyEvent($event)) {
            throw new ForbiddenException(__('You do not have permission to do that.'));
        }
        if ($this->request->is('Post')) {
            $workflow_ids = [];
            foreach ($this->request->data['Event'] as $workflow_id => $enabled) {
                if ($workflow_id === 'environment_variables') {
                    continue;
                }
                if ($enabled) {
                    $workflow_ids[] = $workflow_id;
                }
            }
            $env_vars = $this->request->data['Event']['environment_variables'];
            try {
                $env_vars = JsonTool::decode($env_vars);
            } catch (Exception $e) {
                $env_vars = [];
            }
            $results = $this->Event->runWorkflow($id, $workflow_ids, $env_vars);
            $succesMessage = __('Successfully ran %s Workflows on Event %s', count($workflow_ids), h($id));
            $errorMessage = __('Error(s) while running Workflow(s): ') . implode(', ', $results['error_messages']);
            if ($this->_isRest() || $this->request->is('ajax')) {
                return $this->RestResponse->saveSuccessResponse('Events', 'runWorkflow', $id, $this->response->type(), $results['success_count'] > 0 ? $succesMessage : $errorMessage);
            } else {
                if ($results['success_count'] > 0) {
                    $this->Flash->success($succesMessage);
                } else {
                    $this->Flash->error($errorMessage);
                }
                $this->redirect([
                    'action' => 'view',
                    $id
                ]);
            }
        } else {
            $this->loadModel('Workflow');
            $workflows = $this->Workflow->fetchAdHocWorkflows(true);
            $workflows = $this->Workflow->attachTriggerParamsToWorkflow($workflows);
            $allowedWorkflows = array_filter($workflows, function($workflow) {
                return $workflow['trigger_scope'] == 'passed_event_ids' && !empty($workflow['Workflow']['enabled']);
            });
            $this->layout = false;
            $this->set('workflows', $allowedWorkflows);
            $this->render('ajax/run_workflow');
        }
    }

    /**
     * An event's peek, the popover the indexes open on an event's id
     * (Elements/Events/peek_link): fetched on the first hover.
     *
     * @param int $id
     */
    public function peek($id)
    {
        $this->request->allowMethod(['get']);
        if ($this->theme !== 'Overmind') {
            throw new NotFoundException(__('Invalid event.'));
        }
        App::uses('EventPeekBatch', 'Tools/EventOverview');
        $events = EventPeekBatch::forIds($this->_closeSession(), [(int)$id]);
        if (empty($events)) {
            throw new NotFoundException(__('Invalid event.'));
        }
        $this->set('event', reset($events));
        $this->layout = false;
        $this->render('/Elements/Events/peek');
    }

    public function getEventInfoById($id)
    {
        $user = $this->_closeSession();
        if (empty($id)) {
            throw new MethodNotAllowedException(__('Invalid ID.'));
        }
        $event = $this->Event->fetchSimpleEvent($user, $id, [
            'fields' => ['Event.id', 'Event.uuid', 'Event.info', 'Event.threat_level_id', 'Event.analysis'],
            'contain' => ['EventTag' => ['Tag.id', 'Tag.name', 'Tag.colour'], 'ThreatLevel.name'],
        ]);
        if ($this->_isRest()) {
            return $this->RestResponse->viewData($event, $this->response->type());
        }

        if ($this->request->is('ajax') || $this->theme === "Overmind") {
            $this->layout = false;
        }

        $this->set('analysisLevels', $this->Event->analysisLevels);
        $this->set('validUuid', Validation::uuid($id));
        $this->set('id', $id);
        $this->set('event', $event);
    }

    /**
     * Chooser of the AI actions available on an event, opened from the event
     * menu: each entry leads to the confirmation of one action.
     *
     * @param int|string $id
     */
    public function aiActions($id)
    {
        $event = $this->Event->fetchSimpleEvent($this->Auth->user(), $id);
        if (empty($event)) {
            throw new NotFoundException(__('Invalid event.'));
        }
        if (!$this->__canModifyEvent($event)) {
            throw new ForbiddenException(__('You do not have permission to modify this event.'));
        }
        if (!Configure::read('Plugin.AI_services_enable')) {
            throw new MethodNotAllowedException(__('The AI services are not enabled on this instance.'));
        }
        $actions = [
            [
                'id' => 'summarize',
                'url' => $this->baseurl . '/events/aiSummarize/' . $event['Event']['id'],
                'icon' => 'fas fa-file-lines',
                'text' => __('Summarise event'),
                'description' => __('The module writes a summary of the event into a new event report.'),
            ],
            [
                'id' => 'extract_indicators',
                'url' => $this->baseurl . '/events/aiExtractIndicators/' . $event['Event']['id'],
                'icon' => 'fas fa-magnifying-glass',
                'text' => __('Extract indicators'),
                'description' => __('The module reads the event reports and proposes attributes and objects; you review them before they are added.'),
            ],
        ];
        // Nothing to extract from: the entry stays visible but cannot be chosen.
        $reports = $this->Event->EventReport->find('count', [
            'conditions' => ['EventReport.event_id' => $event['Event']['id'], 'EventReport.deleted' => 0],
        ]);
        if ($reports === 0) {
            $actions[1]['disabled'] = true;
            $actions[1]['description'] = __('This event has no report: there is nothing to extract indicators from.');
        }
        if ($this->__canModifyTag($event)) {
            $actions[] = [
                'id' => 'recommend_tags',
                'url' => $this->baseurl . '/events/aiRecommendTags/' . $event['Event']['id'],
                'icon' => 'fas fa-tags',
                'text' => __('Recommend tags'),
                'description' => __('The module suggests tags for the event; you pick the ones to attach.'),
            ];
        }
        $this->set('event', $event);
        $this->set('actions', $actions);
        $this->layout = false;
        $this->render('ajax/aiActions');
    }

    /**
     * A4 — extract indicators from the event's reports with the AI module
     * (use-case infoextraction).
     *
     * Browser: GET renders the confirmation; the POST queries the module
     * while the browser waits and renders the review screen import modules
     * use (resolved_misp_format: a page in the legacy theme, the modal body
     * for an AJAX caller in Overmind) — nothing is saved until that screen
     * is submitted to handleModuleResults (R2-D1, R2-D6).
     * REST: the POST applies the extraction directly (R2-D7): a job id when
     * background jobs are on, the counts when it ran inline.
     */
    public function aiExtractIndicators($id)
    {
        $event = $this->Event->fetchSimpleEvent($this->Auth->user(), $id);
        if (empty($event)) {
            throw new NotFoundException(__('Invalid event.'));
        }
        if (!$this->__canModifyEvent($event)) {
            throw new ForbiddenException(__('You do not have permission to modify this event.'));
        }
        if (!Configure::read('Plugin.AI_services_enable')) {
            throw new MethodNotAllowedException(__('The AI services are not enabled on this instance.'));
        }
        $eventId = (int)$event['Event']['id'];
        $this->loadModel('Module');
        if (!$this->request->is('post')) {
            if ($this->_isRest()) {
                throw new MethodNotAllowedException(__('This endpoint only accepts POST requests.'));
            }
            $this->set('event', $event);
            $this->set('reports', $this->Event->EventReport->find('count', [
                'conditions' => ['EventReport.event_id' => $eventId, 'EventReport.deleted' => 0],
            ]));
            $this->set('minConfidence', $this->Module->aiSetting('min_confidence'));
            $this->set('timeout', (int)$this->Module->aiSetting('timeout') ?: 300);
            $this->layout = false;
            return $this->render('ajax/aiExtractIndicatorsConfirmationForm');
        }
        if ($this->_isRest()) {
            try {
                $result = $this->Event->aiExtractIndicatorsRouter($this->Auth->user(), $eventId);
            } catch (Exception $e) {
                return $this->RestResponse->saveFailResponse('Events', 'aiExtractIndicators', $eventId, $e->getMessage(), $this->response->type());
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
        // Browser: review first. The module is queried now; the review screen
        // saves through handleModuleResults.
        $isAjax = $this->request->is('ajax');
        $timeout = (int)$this->Module->aiSetting('timeout') ?: 300;
        @set_time_limit($timeout + 30);
        try {
            $resolved = $this->Event->aiExtractIndicators($this->Auth->user(), $eventId);
        } catch (Exception $e) {
            if ($isAjax) {
                return $this->RestResponse->saveFailResponse('Events', 'aiExtractIndicators', $eventId, $e->getMessage(), 'json');
            }
            $this->Flash->error($e->getMessage());
            return $this->redirect(['action' => 'view', $eventId]);
        }
        $counts = Event::aiExtractionCounts($resolved);
        $rejected = $resolved['rejected'];
        unset($resolved['rejected'], $resolved['metadata']);
        if ($counts['attributes'] === 0 && $counts['objects'] === 0 && !$isAjax) {
            $this->Flash->info(Event::aiExtractionMessage($counts));
            return $this->redirect(['action' => 'view', $eventId]);
        }
        $distributionData = $this->Event->Attribute->fetchDistributionData($this->Auth->user());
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
        $this->set('aiRejected', $rejected);
        $this->set('emptyMessage', Event::aiExtractionMessage($counts));
        if ($isAjax) {
            $this->layout = false;
        }
        $this->render('resolved_misp_format');
    }

    /**
     * Summarise an event with the AI module into a new event report.
     * GET renders the confirmation; POST queues the job, or runs it at once
     * when background jobs are off. REST answers with the job id.
     *
     * @param int|string $id
     */
    public function aiSummarize($id)
    {
        $event = $this->Event->fetchSimpleEvent($this->Auth->user(), $id);
        if (empty($event)) {
            throw new NotFoundException(__('Invalid event.'));
        }
        if (!$this->__canModifyEvent($event)) {
            throw new ForbiddenException(__('You do not have permission to modify this event.'));
        }
        if (!Configure::read('Plugin.AI_services_enable')) {
            throw new MethodNotAllowedException(__('The AI services are not enabled on this instance.'));
        }
        if ($this->request->is('post')) {
            try {
                $result = $this->Event->aiSummarizeRouter($this->Auth->user(), $event['Event']['id']);
            } catch (Exception $e) {
                if ($this->_isRest() || $this->request->is('ajax')) {
                    return $this->RestResponse->saveFailResponse('Events', 'aiSummarize', $event['Event']['id'], $e->getMessage(), $this->response->type());
                }
                $this->Flash->error($e->getMessage());
                return $this->redirect(['action' => 'view', $event['Event']['id']]);
            }
            if (isset($result['job_id'])) {
                $message = __('AI summary job #%s queued — refresh the event when it completes.', $result['job_id']);
            } else {
                $message = __('AI summary added to the event as the report "%s".', $result['name']);
                $message .= Event::aiTagsNote($result);
            }
            if ($this->_isRest() || $this->request->is('ajax')) {
                return $this->RestResponse->viewData(
                    array_merge(['saved' => true, 'success' => $message, 'message' => $message], $result),
                    $this->response->type()
                );
            }
            $this->Flash->success($message);
            return $this->redirect(['action' => 'view', $event['Event']['id']]);
        }
        $this->set('event', $event);
        $this->layout = false;
        $this->render('ajax/aiSummarizeConfirmationForm');
    }

    /**
     * Recommend tags for an event with the AI module (A3, inline). GET asks
     * the module synchronously and answers the classified suggestions; POST
     * attaches the accepted names. Edit rights attach global tags; a host-org
     * tagger without them may still accept suggestions, as local tags.
     *
     * @param int|string $id
     */
    public function aiRecommendTags($id)
    {
        $event = $this->Event->fetchSimpleEvent($this->Auth->user(), $id);
        if (empty($event)) {
            throw new NotFoundException(__('Invalid event.'));
        }
        $local = !$this->__canModifyEvent($event);
        if (!$this->__canModifyTag($event, $local)) {
            throw new ForbiddenException(__('You do not have permission to tag this event.'));
        }
        if (!Configure::read('Plugin.AI_services_enable')) {
            throw new MethodNotAllowedException(__('The AI services are not enabled on this instance.'));
        }
        $eventId = (int)$event['Event']['id'];
        // A plain AJAX caller (no Accept header) gets JSON, not JSON escaped
        // for an HTML document.
        $format = $this->_isRest() ? $this->response->type() : 'json';
        if ($this->request->is('post')) {
            $names = $this->request->data['tags'] ?? ($this->request->data['Event']['tags'] ?? []);
            if (is_string($names)) {
                $decoded = json_decode($names, true);
                $names = is_array($decoded) ? $decoded : [$names];
            }
            $names = is_array($names) ? array_values(array_filter($names, 'is_string')) : [];
            if (empty($names)) {
                $error = __('No tags were selected.');
                if ($this->_isRest() || $this->request->is('ajax')) {
                    return $this->RestResponse->saveFailResponse('Events', 'aiRecommendTags', $eventId, $error, $format);
                }
                $this->Flash->error($error);
                return $this->redirect(['action' => 'view', $eventId]);
            }
            try {
                $result = $this->Event->aiAttachTags($this->Auth->user(), $event, $names, $local);
            } catch (Exception $e) {
                if ($this->_isRest() || $this->request->is('ajax')) {
                    return $this->RestResponse->saveFailResponse('Events', 'aiRecommendTags', $eventId, $e->getMessage(), $format);
                }
                $this->Flash->error($e->getMessage());
                return $this->redirect(['action' => 'view', $eventId]);
            }
            $message = Event::aiTagResultMessage($result);
            $saved = $result['attached'] > 0 || $result['failed'] === 0;
            if ($this->_isRest() || $this->request->is('ajax')) {
                return $this->RestResponse->viewData(
                    array_merge([
                        'saved' => $saved,
                        'success' => $message,
                        'message' => $message,
                        'check_publish' => !$local && $result['attached'] > 0,
                    ], $result),
                    $format
                );
            }
            if ($saved) {
                $this->Flash->success($message);
            } else {
                $this->Flash->error($message);
            }
            return $this->redirect(['action' => 'view', $eventId]);
        }
        // The tag-suggest backend is retrieval, not generation, but the call
        // is still bound by the module timeout.
        $this->loadModel('Module');
        $timeout = (int)$this->Module->aiSetting('timeout') ?: 300;
        @set_time_limit($timeout + 30);
        $rows = [];
        $provenance = [];
        $error = null;
        try {
            $answer = $this->Event->aiRecommendTags($this->Auth->user(), $eventId, $local);
            $rows = $answer['Tag'];
            $provenance = $answer['provenance'];
        } catch (Exception $e) {
            if ($this->_isRest()) {
                return $this->RestResponse->saveFailResponse('Events', 'aiRecommendTags', $eventId, $e->getMessage(), $format);
            }
            $error = $e->getMessage();
        }
        if ($this->_isRest()) {
            return $this->RestResponse->viewData([
                'event_id' => $eventId,
                'local' => $local,
                'Tag' => $rows,
                'provenance' => $provenance,
            ], $this->response->type());
        }
        // The provenance names as tag chips: stored colour when the row
        // exists, the name's colour otherwise (as the suggestion rows).
        $Tag = $this->Event->EventTag->Tag;
        $colours = empty($provenance) ? [] : $Tag->find('list', [
            'conditions' => ['LOWER(Tag.name)' => array_map('mb_strtolower', $provenance)],
            'fields' => ['Tag.name', 'Tag.colour'],
        ]);
        $colours = array_change_key_case($colours, CASE_LOWER);
        $provenanceRows = [];
        foreach ($provenance as $name) {
            $provenanceRows[] = ['name' => $name, 'colour' => $colours[mb_strtolower($name)] ?? $Tag->tagColor($name)];
        }
        $this->set('event', $event);
        $this->set('rows', $rows);
        $this->set('provenance', $provenanceRows);
        $this->set('local', $local);
        $this->set('error', $error);
        $this->set('canCreate', !empty($this->Auth->user('Role')['perm_tag_editor']));
        $this->layout = false;
        $this->render('ajax/aiRecommendTags');
    }

    public function enrichEvent($id)
    {
        $event = $this->Event->fetchSimpleEvent($this->Auth->user(), $id);
        if (empty($event)) {
            throw new MethodNotAllowedException(__('Invalid Event'));
        }
        if (!$this->__canModifyEvent($event)) {
            throw new ForbiddenException(__('You do not have permission to do that.'));
        }
        $this->Event->insertLock($this->Auth->user(), $event['Event']['id']);
        if ($this->request->is('post')) {
            $modules = array();
            if (!isset($this->request->data['Event'])) {
                $this->request->data = array('Event' => $this->request->data);
            }
            foreach ($this->request->data['Event'] as $module => $enabled) {
                if ($enabled) {
                    $modules[] = $module;
                }
            }
            $result = $this->Event->enrichmentRouter(array(
                'user' => $this->Auth->user(),
                'event_id' => $event['Event']['id'],
                'modules' => $modules
            ));
            if ($this->_isRest()) {
                return $this->RestResponse->successResponse($id, 'enrichEvent', $result);
            } else {
                if ($result === true) {
                    $result = __('Enrichment task queued for background processing. Check back later to see the results.');
                }
                $this->Flash->success($result);
                $this->redirect([
                    'action' => 'view',
                    $id
                ]);
            }
        } else {
            $this->loadModel('Module');
            $modules = $this->Module->getEnabledModules($this->Auth->user(), 'expansion');
            $this->layout = false;
            $this->set('modules', $modules);
            $this->render('ajax/enrich_event');
        }
    }

    public function addEventLock($id)
    {
        if (!$this->request->is('post')) {
            throw new MethodNotAllowedException('This endpoint requires a POST request.');
        }

        $event = $this->Event->fetchSimpleEvent($this->Auth->user(), $id);
        if (empty($event)) {
            throw new MethodNotAllowedException(__('Invalid Event'));
        }
        if (!$this->__canModifyEvent($event)) {
            throw new UnauthorizedException(__('You do not have permission to do that.'));
        }

        $this->loadModel('EventLock');
        $lockId = $this->EventLock->insertLockApi($event['Event']['id'], $this->Auth->user());
        return $this->RestResponse->viewData(['lock_id' => $lockId], $this->response->type());
    }

    public function removeEventLock($id, $lockId)
    {
        if (!$this->request->is('post')) {
            throw new MethodNotAllowedException('This endpoint requires a POST request.');
        }

        $event = $this->Event->fetchSimpleEvent($this->Auth->User(), $id);
        if (empty($event)) {
            throw new MethodNotAllowedException(__('Invalid Event'));
        }

        $this->loadModel('EventLock');
        $deleted = $this->EventLock->deleteApiLock($event['Event']['id'], $lockId, $this->Auth->user());
        return $this->RestResponse->viewData(['deleted' => $deleted], $this->response->type());
    }

    public function checkLocks($id, $timestamp)
    {
        $user = $this->_closeSession();

        $event = $this->Event->find('first', array(
            'recursive' => -1,
            'conditions' => ['Event.id' => $id],
            'fields' => ['Event.orgc_id', 'Event.timestamp', 'Event.user_id'],
        ));
        // Return empty response if event not found or user don't have permission to modify it
        if (empty($event) || !$this->__canModifyEvent($event, $user)) {
            return new CakeResponse(['status' => 204]);
        }

        $this->loadModel('EventLock');
        $locks = $this->EventLock->checkLock($user, $id);

        $editors = [];
        foreach ($locks as $t) {
            if ($t['type'] === 'user' && $t['User']['id'] !== $user['id']) {
                if (!$this->_isSiteAdmin() && $t['User']['org_id'] != $user['org_id']) {
                    $editors[] = __('another user');
                } else {
                    $editors[] = $t['User']['email'];
                }
            } else if ($t['type'] === 'job') {
                $editors[] = __('background job');
            } else if ($t['type'] === 'api') {
                $editors[] = __('external tool');
            }
        }
        $editors = array_unique($editors);

        if ($event['Event']['timestamp'] > $timestamp && empty($editors)) {
            $message = __('<b>Warning</b>: This event view is outdated. Please reload page to see the latest changes.');
            $this->set('class', 'alert');
        } else if ($event['Event']['timestamp'] > $timestamp) {
            $message = __('<b>Warning</b>: This event view is outdated, because is currently being edited by: %s. Please reload page to see the latest changes.', h(implode(', ', $editors)));
            $this->set('class', 'alert');
        } else if (empty($editors)) {
            return new CakeResponse(['status' => 204]);
        } else {
            $message = __('This event is currently being edited by: %s', h(implode(', ', $editors)));
            $this->set('class', 'alert alert-info');
        }

        $this->set('message', $message);
        $this->layout = false;
        $this->render('/Events/ajax/event_lock');
    }

    public function getEditStrategy($id)
    {
        $user = $this->Auth->user();
        $event = $this->Event->fetchSimpleEvent($user, $id, [
            'fields' => ['Event.id', 'Event.uuid', 'Event.orgc_id', 'Event.user_id']
        ]);
        if (empty($event)) {
            throw new NotFoundException(__('Invalid event'));
        }
        $response = array('extensions' => array());
        if ($this->__canModifyEvent($event)) {
            $response['strategy'] = 'edit';
        } else {
            $response['strategy'] = 'extend';
        }
        $conditions = $this->Event->createEventConditions($user);
        $conditions['AND'][] = [
            'Event.extends_uuid' => $event['Event']['uuid'],
            'Event.orgc_id' => $user['org_id']
        ];
        $extendedEvents = $this->Event->find('all', array(
            'recursive' => -1,
            'fields' => array('Event.id', 'Event.info', 'Event.uuid'),
            'conditions' => $conditions
        ));
        foreach ($extendedEvents as $extendedEvent) {
            $response['extensions'][] = $extendedEvent['Event'];
        }
        return $this->RestResponse->viewData($response, $this->response->type());
    }
    public function upload_analysis_file($eventId)
    {
        $data = array();
        $this->set('eventId', $eventId);
        $this->set('file_uploaded', "0");
        $this->set('file_name', "");

        if (!$this->userRole['perm_modify']) {
            throw new UnauthorizedException('You do not have permission to do that.');
        }

        $overmindModal = $this->request->is('ajax') && $this->theme === 'Overmind';

        if ($this->request->is('post') && !empty($this->request['data']['Event']['analysis_file']['name'])) {
            $this->set('file_uploaded', "1");
            $this->set('file_name', $this->request['data']['Event']['analysis_file']['name']);
            $tmp_name = $this->request['data']['Event']['analysis_file']['tmp_name'];
            if (((isset($fileupload['error']) && $fileupload['error'] == 0) || (!empty($tmp_name) && $tmp_name != 'none')) && is_uploaded_file($tmp_name)) {
                $this->set('file_content', file_get_contents($tmp_name));
            } else {
                throw new InternalErrorException('Upload failed or invalid file name.');
            }
            if ($overmindModal) {
                $this->layout = false;
                $this->render('mactime_resolution');
            }
        //$result = $this->Event->upload_mactime($this->Auth->user(), );
        } elseif ($this->request->is('post') && $this->request['data']['SelectedData']['mactime_data']) {
            // Find the event that is to be updated
            if (Validation::uuid($eventId)) {
                $eventFindParams['conditions']['Event.uuid'] = $eventId;
            } elseif (is_numeric($eventId)) {
                $eventFindParams['conditions']['Event.id'] = $eventId;
            } else {
                throw new NotFoundException(__('Invalid event.'));
            }
            $event = $this->Event->find('first', $eventFindParams);
            if (empty($event) || (!$this->_isSiteAdmin() && $event['Event']['orgc_id'] != $this->Auth->user('org_id'))) {
                throw new NotFoundException(__('Invalid event.'));
            }
            $this->Event->assertNotProtectedFromSyncUser($this->Auth->user(), $event);
            $eventId = $event['Event']['id'];

            $fileName = $this->request['data']['SelectedData']['mactime_file_name'];
            $fileData = $this->request['data']['SelectedData']['mactime_file_content'];
            $object = array();
            $data = json_decode($this->request['data']['SelectedData']['mactime_data'], true);
            $firstObject = 1;
            foreach ($data as $objectData) {
                $object['Object'] = array(
                    'name' => 'mactime-timeline-analysis',
                    'meta-category' => 'file',
                    'description' => 'Mactime template, used in forensic investigations to describe the timeline of a file activity',
                    'template_version' => 1,
                    'template_uuid' => '58149b06-eabe-4937-9dac-01d63f504e14'
                );

                $object['Attribute'] = array(
                    [
                        "event_id" => $eventId,
                        "category"=> "Other",
                        "type" => "text",
                        "to_ids" => false,
                        "distribution" => "5",
                        "object_relation" => "filepath",
                        "value" => $objectData['filepath']
                    ],
                    [
                        "event_id" => $eventId,
                        "category" => "Other",
                        "type" => "datetime",
                        "to_ids" => false,
                        "distribution" => "5",
                        "object_relation" => "datetime",
                        "value" => $objectData['time_accessed']
                    ],
                    [
                        "event_id" => $eventId,
                        "category" => "Other",
                        "type" => "text",
                        "to_ids" => false,
                        "distribution" => "5",
                        "object_relation" => "fileSize",
                        "value" => $objectData['file_size']
                    ],
                    [
                        "event_id" => $eventId,
                        "category" => "Other",
                        "type" => "text",
                        "to_ids" => false,
                        "distribution" => "5",
                        "object_relation" => "activityType",
                        "value" => $objectData['activity_type']
                    ],
                    [
                        "event_id" => $eventId,
                        "category" => "Other",
                        "type" => "text",
                        "to_ids" => false,
                        "distribution" => "5",
                        "object_relation" => "filePermissions",
                        "value" => $objectData['permissions']
                    ],
                    [
                        "event_id" => $eventId,
                        "category" => "External analysis",
                        "type" => "attachment",
                        "to_ids" => false,
                        "distribution" => "5",
                        "object_relation" => "file",
                        "value" => $fileName,
                        "data" => base64_encode($fileData),
                        "comment" => "Mactime source file"
                    ]

                    );
                $this->loadModel('MispObject');
                $ObjectResult = $this->MispObject->saveObject($object, $eventId, false, $this->Auth->user());
                $temp = $this->MispObject->ObjectReference->Object->find('first', array(
                    'recursive' => -1,
                    'fields' => array('Object.uuid','Object.id'),
                    'conditions' => array('Object.id' =>$ObjectResult)
                ));

                if ($firstObject === 0) {
                    $objectRef['referenced_id'] = $PreviousObjRef['Object']['id'];
                    $objectRef['referenced_uuid'] = $PreviousObjRef['Object']['uuid'];
                    $objectRef['object_id'] = $ObjectResult;
                    $objectRef['relationship_type'] = "preceded-by";
                    $this->loadModel('MispObject');
                    $result = $this->MispObject->ObjectReference->captureReference($objectRef, $eventId);
                    $objectRef['referenced_id'] = $temp['Object']['id'];
                    $objectRef['referenced_uuid'] = $temp['Object']['uuid'];
                    $objectRef['object_id'] = $PreviousObjRef['Object']['id'];
                    $objectRef['relationship_type'] = "followed-by";
                    $this->loadModel('MispObject');
                    $result = $this->MispObject->ObjectReference->captureReference($objectRef, $eventId);
                    $PreviousObjRef = $temp;
                } else {
                    $PreviousObjRef = $temp;
                    $firstObject = 0;
                }
            }
            if ($overmindModal) {
                if ($this->_isRest()) {
                    return new CakeResponse([
                        'body' => json_encode(['saved' => true, 'count' => count($data)]),
                        'type' => 'json',
                    ]);
                } else {
                    $this->Flash->success(__('Object(s) created'));
                    $this->redirect('/events/view/' . $eventId);
                }
            }
            $this->redirect('/events/view/' . $eventId);
        }
    }

    public function cullEmptyEvents()
    {
        // Irreversible mass delete, and it runs with skipBlocklist set, so the
        // deleted events leave no trace to re-sync against. Both shipped themes
        // already reach it by postButton/postLink; without this guard a bodyless
        // GET is never CSRF-validated (SecurityComponent::startup computes
        // $hasData false for one), so an <img src> was enough to fire it.
        $this->request->allowMethod(['post']);
        $eventIds = $this->Event->find('list', array(
            'conditions' => array('Event.published' => 1),
            'fields' => array('Event.id', 'Event.uuid'),
            'recursive' => -1
        ));
        $count = 0;
        $this->Event->skipBlocklist = true;
        foreach ($eventIds as $eventId => $eventUuid) {
            $result = $this->Event->Attribute->find('first', array(
                'conditions' => array('Attribute.event_id' => $eventId),
                'recursive' => -1,
                'fields' => array('Attribute.id', 'Attribute.event_id')
            ));
            if (empty($result)) {
                $this->Event->delete($eventId);
                $count++;
            }
        }
        $this->Event->skipBlocklist = null;
        $message = __('%s event(s) deleted.', $count);
        if ($this->_isRest()) {
            return $this->RestResponse->viewData($message, $this->response->type());
        } else {
            $this->Flash->success($message);
            $this->redirect($this->referer());
        }
    }

    public function runTaxonomyExclusivityCheck($id)
    {
        if (Configure::read('MISP.disable_taxonomy_consistency_checks')) {
            return $this->RestResponse->saveFailResponse('Events', 'runTaxonomyExclusivityCheck', null, 'Taxonomy consistency checks are disabled, set `MISP.disable_taxonomy_consistency_checks` to `false` to enable them.', 'json');
        }

        $conditions = [];
        if (is_numeric($id)) {
            $conditions = array('eventid' => $id);
        } else if (Validation::uuid($id)) {
            $conditions = array('event_uuid' => $id);
        } else {
            throw new NotFoundException(__('Invalid event'));
        }
        $conditions['excludeLocalTags'] = false;
        $conditions['excludeGalaxy'] = true;
        $event = $this->Event->fetchEvent($this->Auth->user(), $conditions);
        if (empty($event)) {
            throw new NotFoundException(__('Invalid event'));
        }
        $event = $event[0];
        $this->loadModel('Taxonomy');
        $allConflicts = [];
        $tagConflicts = $this->Taxonomy->checkIfTagInconsistencies($event['EventTag']);
        if (!empty($tagConflicts['global']) || !empty($tagConflicts['local'])) {
            $tagConflicts['Event'] = $event['Event'];
            $allConflicts[] = $tagConflicts;
        }
        foreach ($event['Object'] as $k => $object) {
            if (isset($object['Attribute'])) {
                foreach ($object['Attribute'] as $k2 => $attribute) {
                    $this->Event->Attribute->removeGalaxyClusterTags($event['Object'][$k]['Attribute'][$k2]);
                    $tagConflicts = $this->Taxonomy->checkIfTagInconsistencies($attribute['AttributeTag']);
                    if (!empty($tagConflicts['global']) || !empty($tagConflicts['local'])) {
                        $tagConflicts['Attribute'] = $event['Object'][$k]['Attribute'][$k2];
                        unset($tagConflicts['Attribute']['AttributeTag'], $tagConflicts['Attribute']['Galaxy'], $tagConflicts['Attribute']['ShadowAttribute']);
                        $allConflicts[] = $tagConflicts;
                    }
                }
            }
        }
        foreach ($event['Attribute'] as $k => $attribute) {
            $this->Event->Attribute->removeGalaxyClusterTags($event['Attribute'][$k]);
            $tagConflicts = $this->Taxonomy->checkIfTagInconsistencies($attribute['AttributeTag']);
            if (!empty($tagConflicts['global']) || !empty($tagConflicts['local'])) {
                $tagConflicts['Attribute'] = $event['Attribute'][$k];
                unset($tagConflicts['Attribute']['AttributeTag'], $tagConflicts['Attribute']['Galaxy'], $tagConflicts['Attribute']['ShadowAttribute']);
                $allConflicts[] = $tagConflicts;
            }
        }
        return $this->RestResponse->viewData($allConflicts);
    }

    /**
     * @param array $event
     * @return CakeResponseFile
     * @throws Exception
     */
    private function __restResponse(array $event)
    {
        $tmpFile = new TmpFileTool();

        if ($this->request->is('json')) {
            App::uses('JSONConverterTool', 'Tools');
            $prettyPrint = !($this->RestResponse->isAutomaticTool() && empty($event['Event']['protected']));
            JSONConverterTool::convertToTmpFile($event, $tmpFile, $prettyPrint);
            $format = 'json';
        } elseif ($this->request->is('xml')) {
            App::uses('XMLConverterTool', 'Tools');
            $converter = new XMLConverterTool();
            foreach ($converter->frameCollection($converter->convert($event)) as $chunk) {
                $tmpFile->write($chunk);
            }
            $format = 'xml';
        } else {
            throw new Exception("Invalid format, only JSON or XML is supported.");
        }
        return $this->RestResponse->viewData($tmpFile, $format, false, true);
    }

    public function protect($id)
    {
        return $this->__toggleProtect($id, true);
    }

    public function unprotect($id)
    {
        return $this->__toggleProtect($id, false);
    }

    /**
     * @param string|int $id Event ID or UUID
     * @param bool $protect
     * @return CakeResponse|void
     * @throws Exception
     */
    private function __toggleProtect($id, $protect)
    {
        $event = $this->Event->fetchSimpleEvent($this->Auth->user(), $id);
        if (empty($event) || !$this->__canModifyEvent($event)) {
            throw new NotFoundException(__('Invalid event'));
        }
        if ($this->request->is('post')) {
            $event['Event']['protected'] = $protect;
            $event['Event']['timestamp'] = time();
            $event['Event']['published'] = false;
            if ($this->Event->save($event)) {
                $message = __('Event switched to %s mode.', $protect ? __('protected') : __('unprotected'));
                if ($this->_isRest()) {
                    return $this->RestResponse->saveSuccessResponse('events', $protect ? 'protect' : 'unprotect', $event['Event']['id'], false, $message);
                } else {
                    $this->Flash->success($message);
                    $this->redirect(['controller' => 'events', 'action' => 'view', $id]);
                }
            } else {
                $message = __('Something went wrong - could not switch event to %s mode.', $protect ? __('protected') : __('unprotected'));
                if ($this->_isRest()) {
                    return $this->RestResponse->saveFailResponse('Events', $protect ? 'protect' : 'unprotect', $event['Event']['id'], $message);
                } else {
                    $this->Flash->error($message);
                    $this->redirect(['controller' => 'events', 'action' => 'view', $event['Event']['id']]);
                }
            }
        } else {
            $this->set('id', $event['Event']['id']);
            $this->set('title', $protect ? __('Protect event') : __('Remove event protection'));
            $this->set(
                'question',
                $protect ?
                __('Are you sure you want switch the event to protected mode? The event and its subsequent modifications will be rejected by MISP instances that you synchronise with, unless the hop through which the event is propagated has their signing key in the list of event signing keys.'):
                __('Are you sure you want to switch the event to unprotected mode? Unprotected mode is the default behaviour of MISP events, with creation and modification being purely limited by the distribution mechanism and eligible sync users.')
            );
            $this->set('actionName', $protect ? __('Switch to protected mode') : __('Remove protected mode'));
            $this->layout = false;
            $this->render('/genericTemplates/confirm');
        }
    }

    /**
     * @param array $event
     * @return void
     */
    private function __setHighlightedTags($event)
    {
        $this->loadModel('Taxonomy');
        $highlightedTags = $this->Taxonomy->getHighlightedTags($this->Taxonomy->getHighlightedTaxonomies(), $event['EventTag']);
        $this->set('highlightedTags', $highlightedTags);
    }

    /**
     *
     * @param array $events
     * @return array
     */
    private function __attachHighlightedTagsToEvents($events)
    {
        $this->loadModel('Taxonomy');
        $highlightedTaxonomies = $this->Taxonomy->getHighlightedTaxonomies();
        foreach ($events as $k => $event) {
            $events[$k]['Event']['highlightedTags'] = $this->Taxonomy->getHighlightedTags($highlightedTaxonomies, $event['EventTag']);
        }

        return $events;
    }
}
