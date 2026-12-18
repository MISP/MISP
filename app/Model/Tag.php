<?php
App::uses('AppModel', 'Model');
App::uses('ComplexQueryTool', 'Tools');
App::uses('TmpFileTool', 'Tools');
App::uses('JsonTool', 'Tools');
App::uses('LegacyStixIngest', 'Tools');

/**
 * @property EventTag $EventTag
 * @property User $User
 * @property AttributeTag $AttributeTag
 * @property FavouriteTag $FavouriteTag
 * @property Organisation $Organisation
 */
class Tag extends AppModel
{
    public $useTable = 'tags';

    public $displayField = 'name';

    /** @var array Cache for tag name pattern → IDs lookups */
    private $tagNameToIdsCache = [];

    public $actsAs = array(
        'AuditLog',
            'SysLogLogable.SysLogLogable' => array( // TODO Audit, logable
                    'roleModel' => 'Tag',
                    'roleKey' => 'tag_id',
                    'change' => 'full'
            ),
            'Containable'
    );

    public $validate = array(
        'name' => array(
            'required' => array(
                'rule' => array('notBlank', 'name'),
                'message' => 'This field is required.'
            ),
            'valueNotEmpty' => array(
                'rule' => array('valueNotEmpty', 'name'),
            ),
            'unique' => array(
                'rule' => 'isUnique',
                'message' => 'A similar name already exists.',
            ),
        ),
        'colour' => array(
            'valueNotEmpty' => array(
                'rule' => array('valueNotEmpty', 'colour'),
            ),
            'userdefined' => array(
                'rule' => 'validateColour',
                'message' => 'Colour has to be in the RGB format (#FFFFFF)',
            ),
        ),
    );

    public $hasMany = array(
        'EventTag' => array(
            'className' => 'EventTag',
            'dependent' => true
        ),
        'FavouriteTag' => array(
            'dependent' => true
        ),
        'AttributeTag' => array(
            'dependent' => true
        ),
        'TagCollectionTag' => array(
            'dependent' => true
        ),
        'GalaxyClusterRelationTag' => array(
            'dependent' => true
        ),
        'EventReportTag' => array(
            'dependent' => true
        ),
    );

    public $belongsTo = array(
        'Organisation' => array(
            'className' => 'Organisation',
            'foreignKey' => 'org_id',
        ),
        'User' => array(
            'className' => 'User',
            'foreignKey' => 'user_id',
        )
    );

    const RE_GALAXY = '/misp-galaxy:[^:="]+="[^"]+"/i';
    const RE_CUSTOM_GALAXY = '/misp-galaxy:[^:="]+="[a-fA-F0-9]{8}-[a-fA-F0-9]{4}-[a-fA-F0-9]{4}-[a-fA-F0-9]{4}-[a-fA-F0-9]{12}"/i';
    const RE_CUSTOM_CLUSTER_FROM_DEFAULT_GALAXY = '/misp-galaxy:(?:(?![a-fA-F0-9]{8}-[a-fA-F0-9]{4}-[a-fA-F0-9]{4}-[a-fA-F0-9]{4}-[a-fA-F0-9]{12}).)+="[^"]+"/i';

    /**
     * The fields of the restSearch `query` tree (ComplexQueryTool); every tag is visible,
     * as on the index. numerical_value is the stored one, not the user's override.
     */
    const QUERY_FIELDS = [
        'id' => ['kind' => 'int', 'column' => 'Tag.id', 'level' => ['tag']],
        'name' => ['kind' => 'string', 'column' => 'Tag.name', 'level' => ['tag']],
        'colour' => ['kind' => 'string', 'column' => 'Tag.colour', 'lower' => true, 'ops' => ComplexQueryTool::EXACT_STRING_OPS, 'level' => ['tag']],
        'exportable' => ['kind' => 'bool', 'column' => 'Tag.exportable', 'level' => ['tag']],
        'org_id' => ['kind' => 'int', 'column' => 'Tag.org_id', 'level' => ['tag']],
        'user_id' => ['kind' => 'int', 'column' => 'Tag.user_id', 'level' => ['tag']],
        'hide_tag' => ['kind' => 'bool', 'column' => 'Tag.hide_tag', 'level' => ['tag']],
        'numerical_value' => ['kind' => 'int', 'column' => 'Tag.numerical_value', 'nullable' => 'Tag.numerical_value', 'level' => ['tag']],
        'is_galaxy' => ['kind' => 'bool', 'column' => 'Tag.is_galaxy', 'level' => ['tag']],
        'is_custom_galaxy' => ['kind' => 'bool', 'column' => 'Tag.is_custom_galaxy', 'level' => ['tag']],
        'local_only' => ['kind' => 'bool', 'column' => 'Tag.local_only', 'level' => ['tag']],
    ];

    const REST_SEARCH_ORDER_FIELDS = [
        'Tag' => ['id', 'name', 'numerical_value'],
    ];

    const REST_SEARCH_CHUNK = 1000;

    public $validFormats = [
        'json' => ['json', 'JsonExport', 'json'],
        'count' => ['txt', 'CountExport', 'txt'],
    ];

    private $tagOverrides = false;

    private $cachedTagsByName = [];

    public function beforeValidate($options = array())
    {
        $tag = &$this->data['Tag'];
        if (!isset($tag['org_id'])) {
            $tag['org_id'] = 0;
        }
        if (!isset($tag['user_id'])) {
            $tag['user_id'] = 0;
        }
        if (!isset($tag['hide_tag'])) {
            $tag['hide_tag'] = Configure::read('MISP.incoming_tags_disabled_by_default') ? 1 : 0;
        }
        if (!isset($tag['exportable'])) {
            $tag['exportable'] = 1;
        }
        if (!isset($tag['local_only'])) {
            $tag['local_only'] = 0;
        }
        if (isset($tag['name']) && strlen($tag['name']) >= 255) {
            $tag['name'] = substr($tag['name'], 0, 255);
        }
        $tag['is_galaxy'] = preg_match(self::RE_GALAXY, $tag['name']);
        $tag['is_custom_galaxy'] = preg_match(self::RE_CUSTOM_GALAXY, $tag['name']);
        return true;
    }

    public function afterSave($created, $options = array())
    {
        $pubToZmq = Configure::read('Plugin.ZeroMQ_enable') && Configure::read('Plugin.ZeroMQ_tag_notifications_enable');
        $kafkaTopic = $this->kafkaTopic('tag');
        if ($pubToZmq || $kafkaTopic) {
            $tag = $this->find('first', array(
                'recursive' => -1,
                'conditions' => array('Tag.id' => $this->id)
            ));
            $action = $created ? 'add' : 'edit';
            if ($pubToZmq) {
                $pubSubTool = $this->getPubSubTool();
                $pubSubTool->tag_save($tag, $action);
            }
            if ($kafkaTopic) {
                $kafkaPubTool = $this->getKafkaPubTool();
                $kafkaPubTool->publishJson($kafkaTopic, $tag, $action);
            }
        }
    }

    public function beforeDelete($cascade = true)
    {
        $pubToZmq = Configure::read('Plugin.ZeroMQ_enable') && Configure::read('Plugin.ZeroMQ_tag_notifications_enable');
        $kafkaTopic = $this->kafkaTopic('tag');
        if ($pubToZmq || $kafkaTopic) {
            if (!empty($this->id)) {
                $tag = $this->find('first', array(
                    'recursive' => -1,
                    'conditions' => array('Tag.id' => $this->id)
                ));
                if ($pubToZmq) {
                    $pubSubTool = $this->getPubSubTool();
                    $pubSubTool->tag_save($tag, 'delete');
                }
                if ($kafkaTopic) {
                    $kafkaPubTool = $this->getKafkaPubTool();
                    $kafkaPubTool->publishJson($kafkaTopic, $tag, 'delete');
                }
            }
        }
    }

    public function afterFind($results, $primary = false)
    {
        return $this->checkForOverride($results);
    }

    public function validateColour($fields)
    {
        if (!preg_match('/^#[0-9a-f]{6}$/i', $fields['colour'])) {
            return false;
        }
        return true;
    }

    /**
     * The condition matching tag names the way the unique index does.
     *
     * tags.name is case-insensitive. On MySQL that is the column's collation
     * (utf8mb4_unicode_ci), so a plain equality matches every casing straight
     * off the unique key, and wrapping the column in LOWER() would throw that
     * key away and scan the table per lookup (#11114). PostgreSQL has no
     * collation that does this; there the uniqueness is a unique index over
     * lower(name), and the comparison is spelled through LOWER() so the
     * planner takes that index instead.
     *
     * @param string|array $names One name, or a list of them for an IN.
     * @param string|null $operator An operator to append CakePHP-style, such
     *   as 'LIKE'; a pattern is lower-cased with the column on PostgreSQL.
     * @return array One condition, keyed on the field expression.
     */
    public function nameCondition($names, $operator = null)
    {
        $field = 'Tag.name';
        if (!$this->isMysql()) {
            $field = 'LOWER(Tag.name)';
            $names = is_array($names)
                ? array_map('mb_strtolower', $names)
                : mb_strtolower((string)$names);
        }
        if ($operator !== null) {
            $field .= ' ' . $operator;
        }
        return array($field => $names);
    }

    /**
     * @param array $user
     * @param string $tagName
     * @return mixed|null
     */
    public function lookupTagIdForUser(array $user, $tagName)
    {
        $conditions = $this->createConditions($user);
        $conditions = array_merge($conditions, $this->nameCondition($tagName));

        $tagId = $this->find('first', array(
            'conditions' => $conditions,
            'recursive' => -1,
            'fields' => array('Tag.id'),
            'callbacks' => false,
        ));
        if (empty($tagId)) {
            return null;
        }
        return $tagId['Tag']['id'];
    }

    /** @var array<int, int>|null Tag ids with local_only set, loaded once */
    private $localOnlyIds = null;

    /**
     * A local_only tag is only ever attached as local, whichever path saves the link.
     *
     * @param Model $link AttributeTag, EventTag or EventReportTag, from its beforeSave()
     * @return void
     */
    public function enforceLocalOnly(Model $link)
    {
        $data = isset($link->data[$link->alias]) ? $link->data[$link->alias] : [];
        if (!empty($data['local'])) {
            return;
        }
        if (isset($data['tag_id'])) {
            $tagId = $data['tag_id'];
        } elseif (array_key_exists('local', $data) && !empty($link->id)) {
            $tagId = $link->field('tag_id');
        } else {
            return;
        }
        if ($this->localOnlyIds === null) {
            $ids = $this->find('column', [
                'conditions' => ['Tag.local_only' => 1],
                'fields' => ['Tag.id'],
            ]);
            $this->localOnlyIds = array_flip(array_map('intval', $ids));
        }
        if (is_numeric($tagId) && isset($this->localOnlyIds[(int)$tagId])) {
            $link->data[$link->alias]['local'] = 1;
        }
    }

    /**
     * Whether a user's imported data may carry tags: the roles canModifyTag() accepts.
     *
     * @param array $user
     * @return bool
     */
    public static function userCanAttachTags(array $user)
    {
        return !empty($user['Role']['perm_site_admin']) ||
            !empty($user['Role']['perm_tagger']) ||
            !empty($user['Role']['perm_sync']);
    }

    /**
     * Tags among $tagIds that $user may attach, restricted tags included only for their org/user.
     *
     * @param array $user
     * @param array $tagIds
     * @return array Tag.id => local_only flag
     */
    public function attachableTagIdsForUser(array $user, array $tagIds)
    {
        if (empty($tagIds)) {
            return [];
        }
        $conditions = $this->createConditions($user);
        $conditions['Tag.id'] = $tagIds;
        $tags = $this->find('all', [
            'conditions' => $conditions,
            'recursive' => -1,
            'fields' => ['Tag.id', 'Tag.local_only'],
            'callbacks' => false,
        ]);
        $result = [];
        foreach ($tags as $tag) {
            $result[(int)$tag['Tag']['id']] = !empty($tag['Tag']['local_only']);
        }
        return $result;
    }

    /**
     * @param string $tagName
     * @return int|mixed
     */
    public function lookupTagIdFromName($tagName)
    {
        $tagId = $this->find('first', array(
            'conditions' => $this->nameCondition($tagName),
            'recursive' => -1,
            'fields' => array('Tag.id'),
            'callbacks' => false,
        ));
        if (empty($tagId)) {
            return -1;
        } else {
            return $tagId['Tag']['id'];
        }
    }

    /**
     * @param array $user
     * @param bool|null $isGalaxy
     * @return array|int|null
     */
    public function fetchUsableTags(array $user, $isGalaxy = null)
    {
        $conditions = array();
        if (!$user['Role']['perm_site_admin']) {
            $conditions['Tag.org_id'] = array(0, $user['org_id']);
            $conditions['Tag.user_id'] = array(0, $user['id']);
            $conditions['Tag.hide_tag'] = 0;
        }
        if ($isGalaxy !== null) {
            $conditions['Tag.is_galaxy'] = $isGalaxy;
        }
        return $this->find('all', array('conditions' => $conditions, 'recursive' => -1));
    }

    // find all of the tag Ids that belong to the accepted tags and the rejected tags
    public function fetchTagIdsSimple($tags = array())
    {
        $results = array();
        if (!empty($tags)) {
            $results = $this->findTagIdsByTagNames($tags);
            if (empty($results)) {
                $results[] = -1;
            }
        }
        return $results;
    }

    // find all of the tag Ids that belong to the accepted tags and the rejected tags

    /**
     * pass a list of tag names to receive a list of matched tag IDs
     * @param string|array $array
     * @return array|int|null
     */
    public function findTagIdsByTagNames($array)
    {
        if (!is_array($array)) {
            $array = array($array);
        }
        $tagIds = [];
        $tagNames = [];
        $uncachedTagNames = [];

        foreach ($array as $tag) {
            if (is_numeric($tag)) {
                $tagIds[] = $tag;
            } else {
                $tagNames[] = $tag;
                // Check if this tag name pattern is already cached
                if (isset($this->tagNameToIdsCache[$tag])) {
                    $tagIds = array_merge($tagIds, $this->tagNameToIdsCache[$tag]);
                } else {
                    $uncachedTagNames[] = $tag;
                }
            }
        }

        // Only query DB for uncached tag names
        if (!empty($uncachedTagNames)) {
            // Query each uncached tag name individually to enable per-pattern caching
            foreach ($uncachedTagNames as $tagName) {
                $result = $this->find('column', array(
                    'recursive' => -1,
                    'conditions' => ['Tag.name LIKE' => $tagName],
                    'fields' => array('Tag.id')
                ));
                $this->tagNameToIdsCache[$tagName] = $result;
                $tagIds = array_merge($tagIds, $result);
            }
        }

        return array_values(array_unique($tagIds));
    }

    /**
     * @param array $tag
     * @param array $user
     * @param bool $force
     * @return false|int
     * @throws Exception
     */
    public function captureTag(array $tag, array $user, $force=false)
    {
        $tag['name'] = LegacyStixIngest::current()->tagName($tag['name']);
        // Every casing of the name matches, off the unique index - see
        // nameCondition() for how each engine spells that.
        $existingTag = $this->find('first', array(
            'recursive' => -1,
            'conditions' => $this->nameCondition($tag['name']),
            'fields' => ['id', 'org_id', 'user_id'],
            'callbacks' => false,
        ));
        if (empty($existingTag)) {
            if ($force || $user['Role']['perm_tag_editor']) {
                $this->create();
                if (empty($tag['colour'])) {
                    $tag['colour'] = $this->tagColor($tag['name']);
                }
                $tag = array(
                    'name' => $tag['name'],
                    'colour' => $tag['colour'],
                    'exportable' => isset($tag['exportable']) ? $tag['exportable'] : 1,
                    'local_only' => $tag['local_only'] ?? 0,
                    'org_id' => 0,
                    'user_id' => 0,
                    'hide_tag' => Configure::read('MISP.incoming_tags_disabled_by_default') ? 1 : 0
                );
                $this->save($tag);
                return $this->id;
            } else {
                return false;
            }
        }
        if (
            !$user['Role']['perm_site_admin'] &&
            (
                (
                    $existingTag['Tag']['org_id'] != 0 &&
                    $existingTag['Tag']['org_id'] != $user['org_id']
                ) ||
                (
                    $existingTag['Tag']['user_id'] != 0 &&
                    $existingTag['Tag']['user_id'] != $user['id']
                )
            )
        ) {
            return false;
        }
        return $existingTag['Tag']['id'];
    }

    /**
     * The two ai-computer-assisted provenance tags the AI module puts on
     * everything it produces (Module::AI_PROVENANCE_TAGS), guaranteed to
     * exist before an AI write: a name the taxonomy knows is enabled through
     * the Taxonomy model (its colour, linked to the taxonomy, the taxonomy
     * itself left as it is); a name it does not know (taxonomy not loaded,
     * or an older version) is created as a plain tag. No perm_tag_editor is
     * needed for these two names. An existing row reserved for another
     * organisation or user stays unusable and comes back as false.
     *
     * @param array $user
     * @return array tag name => tag id, or false when the tag cannot be used
     */
    public function captureAiProvenanceTags(array $user)
    {
        App::uses('Module', 'Model');
        $names = Module::AI_PROVENANCE_TAGS;
        // Every casing matches, off the unique index - see nameCondition().
        $existing = $this->find('list', array(
            'conditions' => $this->nameCondition($names),
            'fields' => array('Tag.name', 'Tag.id'),
            'recursive' => -1,
        ));
        $existingLower = array_map('mb_strtolower', array_keys($existing));
        $missing = array();
        foreach ($names as $name) {
            if (!in_array(mb_strtolower($name), $existingLower, true)) {
                $missing[] = $name;
            }
        }
        if (!empty($missing)) {
            // Creates only the listed names the taxonomy knows; false when
            // the taxonomy is not loaded. captureTag() below covers the rest.
            $Taxonomy = ClassRegistry::init('Taxonomy');
            $Taxonomy->addTags(Module::AI_PROVENANCE_TAXONOMY, $missing);
        }
        $ids = array();
        foreach ($names as $name) {
            $ids[$name] = $this->captureTag(array('name' => $name), $user, true);
        }
        return $ids;
    }

    /**
     * Generate tag color according to name. So color will be same on all instances.
     * @param string $tagName
     * @return string
     */
    public function tagColor($tagName)
    {
        return '#' . substr(md5($tagName), 0, 6);
    }

    /**
     * @param string $name
     * @param string|false $colour
     * @param null $numerical_value
     * @return int|false Created tag ID or false on error
     * @throws Exception
     */
    public function quickAdd($name, $colour = false, $numerical_value = null)
    {
        $this->create();
        if ($colour === false) {
            $colour = $this->tagColor($name);
        }
        $data = array(
            'name' => $name,
            'colour' => $colour,
            'exportable' => 1,
        );
        if ($numerical_value !== null) {
            $data['numerical_value'] = $numerical_value;
        }
        if ($this->save(['Tag' => $data])) {
            return $this->id;
        } else {
            return false;
        }
    }

    public function quickEdit($tag, $name, $colour, $hide = false, $numerical_value = null, $local_only = -1)
    {
        if ($tag['Tag']['colour'] !== $colour || $tag['Tag']['name'] !== $name || $hide !== false || $tag['Tag']['numerical_value'] !== $numerical_value || ($tag['Tag']['local_only'] !== $local_only && $local_only !== -1)) {
            $tag['Tag']['name'] = $name;
            $tag['Tag']['colour'] = $colour;
            if ($local_only !== -1) {
                $tag['Tag']['local_only'] = $local_only;
            }
            if ($hide !== false) {
                $tag['Tag']['hide_tag'] = $hide;
            }
            if (!is_null($numerical_value)) {
                $tag['Tag']['numerical_value'] = $numerical_value;
            }
            return ($this->save($tag['Tag']));
        }
        return true;
    }

    public function disableTags($tags)
    {
        foreach ($tags as $k => $v) {
            $tags[$k]['Tag']['hide_tag'] = 1;
        }
        return $this->saveAll($tags);
    }

    /**
     * Recover user_id from the session and override numerical_values from userSetting.
     *
     * @param array $tags
     * @return array
     */
    private function checkForOverride($tags)
    {
        $userId = Configure::read('CurrentUserId');
        if ($this->tagOverrides === false && $userId > 0) {
            $this->UserSetting = ClassRegistry::init('UserSetting');
            $this->tagOverrides = $this->UserSetting->getTagNumericalValueOverride($userId);
        }
        if (empty($this->tagOverrides)) {
            return $tags;
        }
        foreach ($tags as $k => $tag) {
            if (isset($tag['Tag']['name'])) {
                $tagName = $tag['Tag']['name'];
                if (isset($this->tagOverrides[$tagName]) && is_numeric($this->tagOverrides[$tagName])) {
                    $tags[$k]['Tag']['original_numerical_value'] = isset($tags[$k]['Tag']['numerical_value']) ? $tags[$k]['Tag']['numerical_value'] : '';
                    $tags[$k]['Tag']['numerical_value'] = $this->tagOverrides[$tagName];
                }
            }
        }
        return $tags;
    }

    public function getTagsByName($tag_names, $containTagConnectors = true)
    {
        $tag_params = array(
            'recursive' => -1,
            'conditions' => array('name' => $tag_names)
        );
        if ($containTagConnectors) {
            $tag_params['contain'] = array('EventTag', 'AttributeTag');
        }
        $tags_temp = $this->find('all', $tag_params);
        $tags = array();
        foreach ($tags_temp as $temp) {
            $tags[mb_strtolower($temp['Tag']['name'])] = $temp;
        }
        return $tags;
    }

    /**
     * @param string $namespace
     * @param bool $containTagConnectors
     * @return array Uppercase tag name in key
     */
    public function getTagsForNamespace($namespace, $containTagConnectors = true)
    {
        $tag_params = array(
            'recursive' => -1,
            'conditions' => array('LOWER(name) LIKE' => strtolower($namespace) . '%'),
        );
        if ($containTagConnectors) {
            $tag_params['contain'] = array('EventTag', 'AttributeTag');
        }
        $tags_temp = $this->find('all', $tag_params);
        $tags = array();
        foreach ($tags_temp as $temp) {
            $tags[strtoupper($temp['Tag']['name'])] = $temp;
        }
        return $tags;
    }

    public function fetchSimpleEventsForTag($id, $user, $useTagName = false)
    {
        if ($useTagName) {
            $tag = $this->find('first', array(
                'recursive' => -1,
                'fields' => array('Tag.id'),
                'conditions' => array('Tag.name' => $id)
            ));
            if (empty($tag)) {
                return array();
            }
            $id = $tag['Tag']['id'];
        }
        $event_ids = $this->EventTag->find('column', array(
            'conditions' => array('EventTag.tag_id' => $id),
            'fields'  => array('EventTag.event_id'),
        ));
        $params = array('conditions' => array('Event.id' => $event_ids));
        $events = $this->EventTag->Event->fetchSimpleEvents($user, $params, true);
        foreach ($events as $k => $event) {
            $event['Event']['Orgc'] = $event['Orgc'];
            $events[$k] = $event['Event'];
        }
        return $events;
    }

    /**
     * @return array
     */
    public function duplicateTags()
    {
        $tags = $this->find('list', [
            'fields' => ['id', 'name'],
            'order' => ['id'],
        ]);
        $duplicates = [];
        $tagsByNormalizedName = [];
        foreach ($tags as $tagId => $tagName) {
            $tagId = (int)$tagId;
            $normalizedName = mb_strtolower(trim($tagName));
            if (isset($tagsByNormalizedName[$normalizedName])) {
                $duplicates[$tagId] = $tagsByNormalizedName[$normalizedName];
            } else {
                $tagsByNormalizedName[$normalizedName] = $tagId;
            }
        }
        $output = [];
        foreach ($duplicates as $sourceId => $destinationId) {
            $output[] = [
                'source_id' => $sourceId,
                'source_name' => $tags[$sourceId],
                'destination_id' => $destinationId,
                'destination_name' => $tags[$destinationId],
            ];
        }
        return $output;
    }

    /**
     * Merge tag $source into $destination. Destination tag will be deleted.
     * @param int|string $source Tag name or tag ID
     * @param int|string $destination Tag name or tag ID
     * @throws Exception
     */
    public function mergeTag($source, $destination)
    {
        $sourceConditions = is_numeric($source) ? ['Tag.id' => $source] : ['Tag.name' => $source];
        $destinationConditions = is_numeric($destination) ? ['Tag.id' => $destination] : ['Tag.name' => $destination];

        $sourceTag = $this->find('first', [
            'conditions' => $sourceConditions,
            'recursive' => -1,
            'fields' => ['Tag.id', 'Tag.name'],
        ]);
        if (empty($sourceTag)) {
            throw new Exception("Tag `$source` not found.");
        }

        $destinationTag = $this->find('first', [
            'conditions' => $destinationConditions,
            'recursive' => -1,
            'fields' => ['Tag.id', 'Tag.name'],
        ]);
        if (empty($destinationTag)) {
            throw new Exception("Tag `$destination` not found.");
        }

        if ($sourceTag['Tag']['id'] === $destinationTag['Tag']['id']) {
            throw new Exception("Source and destination tags are same.");
        }

        $this->AttributeTag->updateAll(['tag_id' => $destinationTag['Tag']['id']], ['tag_id' => $sourceTag['Tag']['id']]);
        $changedTags = $this->AttributeTag->getAffectedRows();
        $this->EventTag->updateAll(['tag_id' => $destinationTag['Tag']['id']], ['tag_id' => $sourceTag['Tag']['id']]);
        $changedTags += $this->EventTag->getAffectedRows();
        $this->GalaxyClusterRelationTag->updateAll(['tag_id' => $destinationTag['Tag']['id']], ['tag_id' => $sourceTag['Tag']['id']]);
        $changedTags += $this->GalaxyClusterRelationTag->getAffectedRows();
        $this->delete($sourceTag['Tag']['id']);

        return [
            'source_tag' => $sourceTag,
            'destination_tag' => $destinationTag,
            'changed' => $changedTags,
        ];
    }

    /**
     * Similar method as `Event::massageTags`, but just removes tags that are part of existing galaxy
     * @param array $user
     * @param array $data
     * @param string $dataType
     * @return array
     */
    public function removeGalaxyClusterTags(array $user, array $data, $dataType = 'Event')
    {
        $possibleGalaxyClusterTag = [];
        foreach ($data[$dataType . 'Tag'] as $k => &$dataTag) {
            if (empty($dataTag['Tag'])) {
                unset($data[$dataType . 'Tag'][$k]);
                continue;
            }
            $dataTag['Tag']['local'] = empty($dataTag['local']) ? 0 : 1;
            if (str_starts_with($dataTag['Tag']['name'], 'misp-galaxy:')) {
                $possibleGalaxyClusterTag[] = $dataTag['Tag']['name'];
            }
        }
        unset($dataTag);

        if (empty($possibleGalaxyClusterTag)) {
            return $data;
        }

        $this->GalaxyCluster = ClassRegistry::init('GalaxyCluster');
        $conditions = $this->GalaxyCluster->buildConditions($user);
        $conditions['GalaxyCluster.tag_name'] = $possibleGalaxyClusterTag;
        $galaxyClusterTags = $this->GalaxyCluster->find('column', [
            'conditions' => $conditions,
            'fields' => ['GalaxyCluster.tag_name'],
        ]);

        foreach ($data[$dataType . 'Tag'] as $k => $dataTag) {
            if (in_array($dataTag['Tag']['name'], $galaxyClusterTags, true)) {
                unset($data[$dataType . 'Tag'][$k]);
            }
        }

        return $data;
    }

    /**
     * @param array $user
     * @return array
     */
    public function createConditions(array $user)
    {
        $conditions = [];
        if (!$user['Role']['perm_site_admin']) {
            $conditions['Tag.org_id'] = [0, $user['org_id']];
            $conditions['Tag.user_id'] = [0, $user['id']];
        }
        return $conditions;
    }

    /**
     * @param string $tagName
     * @return bool
     */
    public function isCustomGalaxyClusterTag($tagName)
    {
        return (bool)preg_match(self::RE_CUSTOM_GALAXY, $tagName);
    }

    public function countRelationships(): array
    {
        $sources = ['EventTag', 'AttributeTag', 'EventReportTag'];
        $counts = [];
        foreach ($sources as $source) {
            $this->{$source}->virtualFields['tag_type_count'] = "COUNT({$source}.id)";
            $counts[$source] = $this->{$source}->find('list', [
                'recursive' => -1,
                'fields' => ["{$source}.relationship_type", 'tag_type_count'],
                'group' => ["{$source}.relationship_type"],
                'conditions' => [
                    'relationship_type !=' => '',
                ]
            ]);
            unset($this->{$source}->virtualFields['tag_type_count']);
        }
        $counts['all'] = [];
        foreach ($counts as $scope => $scopedCounts) {
            foreach ($scopedCounts as $type => $scopedCount) {
                if (!isset($counts['all'][$type])) {
                    $counts['all'][$type] = 0;
                }
                $counts['all'][$type] += $scopedCount;
            }
        }
        return $counts;
    }

    public function getCachedTags($includeClusters=false): array
    {
        $conditions = [
            'Tag.is_galaxy' => !empty($includeClusters),
        ];
        if (empty($this->cachedTagsByName)) {
            $this->cachedTagsByName = $this->find('all', [
                'conditions' => $conditions,
                'recursive' => -1,
                'order' => ['name asc'],
                'fields' => ['Tag.id', 'Tag.name']
            ]);
        }
        return $this->cachedTagsByName;
    }


    public function getAllTagsForSelect($user)
    {
        $conditions = $this->createConditions($user);
        $conditions['Tag.is_galaxy'] = 0;
        $conditions['Tag.hide_tag'] = 0;
        $conditions['Tag.local_only'] = 0;

        $tags = $this->find('all', [
            'conditions' => $conditions,
            'recursive' => -1,
            'order' => ['Tag.name ASC'],
            'fields' => ['Tag.id', 'Tag.name']
        ]);

        return Hash::combine($tags, '{n}.Tag.id', '{n}.Tag.name');
    }

    /**
     * The "All Tags" category of the BS5 tag picker: the tags of
     * getAllTagsForSelect() less those of the taxonomies not enabled, shaped
     * as a list carrying the colour, which the picker needs to draw a tag
     * exactly like Badges/tag.ctp does.
     *
     * @param array $user
     * @return array [['id' => int, 'name' => string, 'colour' => string], ...]
     */
    public function getAllTagsForPicker($user)
    {
        $conditions = $this->createConditions($user);
        $conditions['Tag.is_galaxy'] = 0;
        $conditions['Tag.hide_tag'] = 0;
        $conditions['Tag.local_only'] = 0;
        $enabled = $this->enabledTaxonomyCondition();
        if (!empty($enabled)) {
            $conditions[] = $enabled;
        }

        $tags = $this->find('all', [
            'conditions' => $conditions,
            'recursive' => -1,
            'order' => ['Tag.name ASC'],
            'fields' => ['Tag.id', 'Tag.name', 'Tag.colour']
        ]);

        return array_map(function (array $tag) {
            return $this->pickerTagEntry($tag['Tag']);
        }, $tags);
    }

    /**
     * Leaves out the tags of the taxonomies not enabled, which the tag
     * pickers do not offer to attach.
     *
     * @return array a find() condition, empty when every taxonomy is enabled
     */
    public function enabledTaxonomyCondition()
    {
        $namespaces = ClassRegistry::init('Taxonomy')->disabledNamespaces();
        if (empty($namespaces)) {
            return [];
        }
        // Raw: CakePHP reads a ':' in a condition key as a placeholder.
        $db = $this->getDataSource();
        $list = implode(', ', array_map(function ($namespace) use ($db) {
            return $db->value($namespace, 'string');
        }, $namespaces));
        $namespaceSql = $this->getSqlDialect()->beforeFirst($db->name('Tag.name'), ':');
        return ['OR' => [
            'Tag.name NOT LIKE' => '_%:%',
            "LOWER(TRIM($namespaceSql)) NOT IN ($list)",
        ]];
    }

    /**
     * What the tags index's cards tell about a page of tags beyond its rows:
     * the taxonomy a tag's namespace belongs to and the entry it is, the
     * galaxy cluster it names, and the date of the latest event the user can
     * see carrying it.
     *
     * @param array $tags the page, as TagsController::index() finds it
     * @param array $user
     * @return array tag id => ['taxonomy' => ?array, 'cluster' => ?array, 'last_event' => ?int]
     */
    public function indexCardFacts(array $tags, array $user)
    {
        $facts = [];
        $byNamespace = $galaxyNames = $used = [];
        foreach ($tags as $row) {
            $tag = $row['Tag'];
            $id = (int)$tag['id'];
            $facts[$id] = ['taxonomy' => null, 'cluster' => null, 'last_event' => null];
            if (!empty($tag['is_galaxy'])) {
                $galaxyNames[$tag['name']] = $id;
            } elseif (($colon = strpos($tag['name'], ':')) > 0) {
                $byNamespace[mb_strtolower(substr($tag['name'], 0, $colon))][] = $id;
            }
            if (!empty($tag['count'])) {
                $used[] = $id;
            }
        }
        $names = array_column(array_column($tags, 'Tag'), 'name', 'id');

        if (!empty($byNamespace)) {
            $Taxonomy = ClassRegistry::init('Taxonomy');
            $taxonomies = $Taxonomy->find('all', [
                'recursive' => -1,
                'fields' => ['Taxonomy.id', 'Taxonomy.namespace', 'Taxonomy.enabled'],
                'conditions' => ['Taxonomy.namespace' => array_keys($byNamespace)],
            ]);
            foreach ($taxonomies as $taxonomy) {
                $taxonomy = $taxonomy['Taxonomy'];
                $entries = [];
                foreach ($Taxonomy->getTaxonomy($taxonomy['id'], false)['entries'] ?? [] as $entry) {
                    $entries[mb_strtoupper($entry['tag'])] = $entry;
                }
                foreach ($byNamespace[mb_strtolower($taxonomy['namespace'])] ?? [] as $id) {
                    $entry = $entries[mb_strtoupper($names[$id])] ?? null;
                    $facts[$id]['taxonomy'] = [
                        'id' => (int)$taxonomy['id'],
                        'namespace' => $taxonomy['namespace'],
                        'enabled' => !empty($taxonomy['enabled']),
                        'entry' => $entry !== null,
                        'expanded' => $entry['expanded'] ?? null,
                        'description' => $entry['description'] ?? null,
                    ];
                }
            }
        }

        if (!empty($galaxyNames)) {
            $clusters = ClassRegistry::init('GalaxyCluster')->fetchGalaxyClusters($user, [
                'conditions' => ['GalaxyCluster.tag_name' => array_keys($galaxyNames)],
                'fields' => [
                    'GalaxyCluster.id', 'GalaxyCluster.value', 'GalaxyCluster.description',
                    'GalaxyCluster.tag_name', 'GalaxyCluster.default', 'GalaxyCluster.galaxy_id',
                ],
                'contain' => [],
            ]);
            $galaxies = empty($clusters) ? [] : ClassRegistry::init('Galaxy')->find('all', [
                'recursive' => -1,
                'fields' => ['Galaxy.id', 'Galaxy.name', 'Galaxy.icon'],
                'conditions' => ['Galaxy.id' => array_unique(Hash::extract($clusters, '{n}.GalaxyCluster.galaxy_id'))],
            ]);
            $galaxies = array_column(array_column($galaxies, 'Galaxy'), null, 'id');
            $byName = [];
            foreach ($galaxyNames as $name => $id) {
                $byName[mb_strtolower($name)] = $id;
            }
            foreach ($clusters as $cluster) {
                $id = $byName[mb_strtolower($cluster['GalaxyCluster']['tag_name'])] ?? null;
                if ($id === null || $facts[$id]['cluster'] !== null) {
                    continue;
                }
                $facts[$id]['cluster'] = [
                    'id' => (int)$cluster['GalaxyCluster']['id'],
                    'value' => $cluster['GalaxyCluster']['value'],
                    'description' => $cluster['GalaxyCluster']['description'],
                    'default' => !empty($cluster['GalaxyCluster']['default']),
                    'galaxy' => $galaxies[$cluster['GalaxyCluster']['galaxy_id']] ?? [],
                ];
            }
        }

        foreach ($this->EventTag->lastEventDateForTags($used, $user) as $id => $date) {
            if (isset($facts[$id]) && $date) {
                $facts[$id]['last_event'] = strtotime($date) ?: null;
            }
        }
        return $facts;
    }

    /**
     * The "Custom Tags" category of the BS5 tag picker: the tags that belong
     * to no taxonomy.
     *
     * @param array $user
     * @return array [['id' => int, 'name' => string, 'colour' => string], ...]
     */
    public function getCustomTagsForPicker($user)
    {
        $taxonomy = ClassRegistry::init('Taxonomy');
        $customRaw = $taxonomy->getAllTaxonomyTags(true, $user, true, true, false);

        $tags = [];
        foreach ($customRaw as $entry) {
            $tag = $entry['Tag'];
            if (!empty($tag['hide_tag']) || !empty($tag['is_galaxy'])) {
                continue;
            }
            $tags[] = $this->pickerTagEntry($tag);
        }
        return $tags;
    }

    /**
     * One picker entry, with the colour fallback the picker and
     * Badges/tag.ctp both use for a tag whose colour was never set.
     *
     * @param array $tag a Tag row (unwrapped)
     * @return array
     */
    public function pickerTagEntry(array $tag)
    {
        return [
            'id' => (int)$tag['id'],
            'name' => $tag['name'],
            'colour' => !empty($tag['colour']) ? $tag['colour'] : '#0088cc',
        ];
    }

    /**
     * Takes only `query`, paging, `order` and `returnFormat` (json or count).
     *
     * @param array|null $complexQuery the `query` tree, checked and passed only by AppController::restSearch()
     */
    public function restSearch(array $user, $returnFormat, $filters, $paramsOnly = false, $jobId = false, &$elementCounter = 0, &$renderView = false, &$skippedElementsCounter = 0, $complexQuery = null)
    {
        if (!isset($this->validFormats[$returnFormat])) {
            throw new NotFoundException('Invalid output format.');
        }
        $tool = new ComplexQueryTool($this, ComplexQueryTool::limitsFromConfig(), self::QUERY_FIELDS);
        $order = [];
        if (!empty($filters['order'])) {
            $tool->validateOrder($filters['order'], self::REST_SEARCH_ORDER_FIELDS, 'Tag');
            $order = $this->findOrder($filters['order'], 'Tag', self::REST_SEARCH_ORDER_FIELDS['Tag']) ?? [];
        }
        // a unique last key, or OFFSET paging can repeat or skip rows
        if (!preg_grep('/^Tag\.id /', $order)) {
            $order[] = 'Tag.id asc';
        }
        $limit = (int)($filters['limit'] ?? 0);
        if ($limit < 0) {
            throw new BadRequestException(__('The limit must be a positive integer.'));
        }
        $conditions = [];
        if ($complexQuery !== null) {
            $conditions['AND'][] = $tool->compile($tool->validate($complexQuery));
        }
        $tmpfile = new TmpFileTool();
        if ($returnFormat === 'count') {
            $elementCounter = $this->find('count', ['conditions' => $conditions, 'recursive' => -1]);
            $tmpfile->write((string)$elementCounter);
            return $tmpfile;
        }
        $namespaces = [];
        foreach (ClassRegistry::init('Taxonomy')->listTaxonomies(['full' => false, 'enabled' => true]) as $namespace => $taxonomy) {
            $namespaces[mb_strtolower($namespace)] = $taxonomy;
        }
        $entries = [];
        $offset = $this->restSearchOffset($filters, $limit);
        $elementCounter = 0;
        $separator = '';
        $tmpfile->write('{"response": [');
        do {
            $size = $limit ? min(self::REST_SEARCH_CHUNK, $limit - $elementCounter) : self::REST_SEARCH_CHUNK;
            $tags = $this->find('all', [
                'conditions' => $conditions,
                'recursive' => -1,
                'order' => $order,
                'limit' => $size,
                'offset' => $offset + $elementCounter,
            ]);
            foreach ($this->restSearchRows($tags, $user, $namespaces, $entries) as $row) {
                $tmpfile->write($separator . JsonTool::encode($row));
                $separator = ',';
            }
            $elementCounter += count($tags);
        } while (count($tags) === $size && (!$limit || $elementCounter < $limit));
        $tmpfile->write(']}' . PHP_EOL);
        return $tmpfile;
    }

    /**
     * Rows as the REST index returns its tags, statistics included.
     *
     * @param array $namespaces the enabled taxonomies by lowercased namespace
     * @param array $entries their entries' expansions by namespace, filled as needed
     */
    private function restSearchRows(array $tags, array $user, array $namespaces, array &$entries)
    {
        if (empty($tags)) {
            return [];
        }
        $ids = array_column(array_column($tags, 'Tag'), 'id');
        $favourites = array_flip($this->FavouriteTag->find('column', [
            'conditions' => ['FavouriteTag.user_id' => $user['id'], 'FavouriteTag.tag_id' => $ids],
            'fields' => ['FavouriteTag.tag_id'],
        ]));
        $eventCounts = $this->EventTag->countForTags($ids, $user);
        $attributeCounts = $this->AttributeTag->countForTags($ids, $user);
        $rows = [];
        foreach ($tags as $tag) {
            $record = $tag['Tag'];
            $record['favourite'] = isset($favourites[$record['id']]);
            // the taxonomy only if the tag really is one of its entries
            $colonPos = strpos($record['name'], ':');
            $namespace = $colonPos > 0 ? mb_strtolower(substr($record['name'], 0, $colonPos)) : null;
            if ($namespace !== null && isset($namespaces[$namespace])) {
                if (!isset($entries[$namespace])) {
                    $entries[$namespace] = ClassRegistry::init('Taxonomy')->getTaxonomyTags($namespaces[$namespace]['id'], true);
                }
                $upperName = strtoupper($record['name']);
                if (isset($entries[$namespace][$upperName])) {
                    $record['Taxonomy'] = $namespaces[$namespace];
                    $record['Taxonomy']['expanded'] = $entries[$namespace][$upperName];
                }
            }
            $record['count'] = (int)($eventCounts[$record['id']] ?? 0);
            $record['attribute_count'] = (int)($attributeCounts[$record['id']] ?? 0);
            $rows[] = ['Tag' => $record];
        }
        return $rows;
    }
}
