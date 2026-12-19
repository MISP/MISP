<?php

/**
 * Which log rows an organisation admin may read in full.
 *
 * A row's values - its change and the title built from the record - belong
 * to the record the row is about. The reader sees them only when that record
 * is their organisation's: one of its events and what the event holds, the
 * organisation itself, its users and what belongs to them, or a sharing group
 * the organisation is in. Everything else (other organisations' data,
 * servers, feeds, roles, settings, blocklists) is not theirs to read, nor is
 * a row whose record (or, by event id, event) no longer exists. Site admins
 * read everything.
 *
 * readable() answers for a page of rows with a fixed number of queries;
 * readableCondition() is the same rule as a find condition.
 */
class LogTargetAccess
{
    /** Records held by an event: logged model name => [model, table] */
    const EVENT_MODELS = [
        'Event' => ['Event', 'events'],
        'Attribute' => ['MispAttribute', 'attributes'],
        'ShadowAttribute' => ['ShadowAttribute', 'shadow_attributes'],
        'Object' => ['MispObject', 'objects'],
        'MispObject' => ['MispObject', 'objects'],
        'ObjectReference' => ['ObjectReference', 'object_references'],
        'EventReport' => ['EventReport', 'event_reports'],
        'Sighting' => ['Sighting', 'sightings'],
        'EventTag' => ['EventTag', 'event_tags'],
        'AttributeTag' => ['AttributeTag', 'attribute_tags'],
    ];

    /** Records belonging to a user: logged model name => [model, table] */
    const USER_MODELS = [
        'User' => ['User', 'users'],
        'AuthKey' => ['AuthKey', 'auth_keys'],
        'UserSetting' => ['UserSetting', 'user_settings'],
        'UserLoginProfile' => ['UserLoginProfile', 'user_login_profiles'],
    ];

    /** Ids per IN () list, for a REST call that asks for every row at once */
    const CHUNK = 1000;

    /** @var array */
    private $user;

    /** @var int */
    private $orgId;

    /** @var bool */
    private $byEventId;

    /** @var callable */
    private $loadModel;

    /** @var array<string, object> */
    private $models = [];

    /**
     * @param array $user The reader, with org_id and Role
     * @param bool $byEventId True when every row of an event-held record
     *   carries that record's event_id (audit_logs): the event is then taken
     *   from the row, and a row without one is not readable.
     * @param callable|null $loadModel fn(string $name): Model, defaults to
     *   ClassRegistry::init
     */
    public function __construct(
        array $user,
        $byEventId = false,
        ?callable $loadModel = null
    ) {
        $this->user = $user;
        $this->orgId = (int)($user['org_id'] ?? 0);
        $this->byEventId = (bool)$byEventId;
        $this->loadModel = $loadModel ?? function ($name) {
            return ClassRegistry::init($name);
        };
    }

    /**
     * @return bool True when the reader may read every row (site admin)
     */
    public function isUnrestricted()
    {
        return !empty($this->user['Role']['perm_site_admin']);
    }

    /**
     * @param array $targets [key => ['model' => string, 'model_id' => int,
     *   'event_id' => int (only read when constructed with $byEventId)]]
     * @return bool[] The same keys, true where the record may be read in full
     */
    public function readable(array $targets)
    {
        if ($this->isUnrestricted()) {
            return array_fill_keys(array_keys($targets), true);
        }
        $readable = array_fill_keys(array_keys($targets), false);
        $events = $users = $groups = $lookups = [];
        foreach ($targets as $key => $target) {
            $model = isset($target['model']) ? (string)$target['model'] : '';
            $id = isset($target['model_id']) ? (int)$target['model_id'] : 0;
            if ($this->byEventId && isset(self::EVENT_MODELS[$model])) {
                $id = isset($target['event_id']) ? (int)$target['event_id'] : 0;
                $model = 'Event';
            }
            if ($id <= 0) {
                continue;
            }
            if ($model === 'Organisation') {
                $readable[$key] = $id === $this->orgId;
            } elseif ($model === 'Event') {
                $events[$id][] = $key;
            } elseif ($model === 'User') {
                $users[$id][] = $key;
            } elseif ($model === 'SharingGroup') {
                $groups[$id][] = $key;
            } elseif (isset(self::EVENT_MODELS[$model])) {
                $class = self::EVENT_MODELS[$model][0];
                $lookups[$class]['event_id'][$id][] = $key;
            } elseif (isset(self::USER_MODELS[$model])) {
                $class = self::USER_MODELS[$model][0];
                $lookups[$class]['user_id'][$id][] = $key;
            }
        }

        // One query per model on the page: record id => event or user id.
        foreach ($lookups as $class => $byParent) {
            foreach ($byParent as $parent => $records) {
                $parents = $this->column($class, $parent, array_keys($records));
                foreach ($parents as $id => $parentId) {
                    foreach ($records[$id] as $key) {
                        if ($parent === 'event_id') {
                            $events[(int)$parentId][] = $key;
                        } else {
                            $users[(int)$parentId][] = $key;
                        }
                    }
                }
            }
        }
        $this->markOwned($readable, 'Event', $events);
        $this->markOwned($readable, 'User', $users);
        if (!empty($groups)) {
            $groupModel = $this->model('SharingGroup');
            foreach ($groupModel->authorizedIds($this->user) as $groupId) {
                foreach ($groups[(int)$groupId] ?? [] as $key) {
                    $readable[$key] = true;
                }
            }
        }
        return $readable;
    }

    /**
     * @param array $results find() results
     * @param string $alias Alias of the log model in $results
     * @return array Keys of the rows whose values the reader may not see. A
     *   row read without its model and model_id is one of them.
     */
    public function hiddenRows(array $results, $alias)
    {
        $targets = [];
        foreach ($results as $key => $result) {
            if (isset($result[$alias]) && is_array($result[$alias])) {
                $targets[$key] = $result[$alias];
            }
        }
        $readable = $this->readable($targets);
        return array_keys(array_filter($readable, function ($ok) {
            return !$ok;
        }));
    }

    /**
     * A find condition true for exactly the rows readable() lets through, so
     * that a search on the values cannot match a row where they are hidden.
     * Every branch costs one primary key probe per row it is asked about.
     *
     * @param string $alias Alias of the log model in the query
     * @return array Empty when the reader may read every row
     */
    public function readableCondition($alias)
    {
        if ($this->isUnrestricted()) {
            return [];
        }
        $model = "$alias.model";
        $id = "$alias.model_id";
        $or = [];
        if ($this->byEventId) {
            $or[] = [
                $model => array_keys(self::EVENT_MODELS),
                $this->ownedSql('events', "$alias.event_id"),
            ];
        } else {
            $or = array_merge(
                $or,
                $this->branches($model, $id, self::EVENT_MODELS, 'event_id')
            );
        }
        $or = array_merge(
            $or,
            $this->branches($model, $id, self::USER_MODELS, 'user_id')
        );
        $or[] = [$model => 'Organisation', $id => $this->orgId];
        $or[] = [
            $model => 'SharingGroup',
            $id => $this->model('SharingGroup')->authorizedIds($this->user),
        ];
        return ['OR' => $or];
    }

    /**
     * @param string $model
     * @param string $id
     * @param array $models self::EVENT_MODELS or self::USER_MODELS
     * @param string $parentKey event_id or user_id
     * @return array One branch per table
     */
    private function branches($model, $id, array $models, $parentKey)
    {
        $parentTable = $parentKey === 'event_id' ? 'events' : 'users';
        $names = [];
        foreach ($models as $name => list(, $table)) {
            $names[$table][] = $name;
        }
        $branches = [];
        foreach ($names as $table => $tableNames) {
            if ($table === $parentTable) {
                $sql = $this->ownedSql($table, $id);
            } else {
                $sql = sprintf(
                    'EXISTS (SELECT 1 FROM %1$s INNER JOIN %2$s'
                    . ' ON %2$s.id = %1$s.%3$s WHERE %1$s.id = %4$s'
                    . ' AND %2$s.org_id = %5$d)',
                    $table,
                    $parentTable,
                    $parentKey,
                    $id,
                    $this->orgId
                );
            }
            if (count($tableNames) === 1) {
                $tableNames = $tableNames[0];
            }
            $branches[] = [$model => $tableNames, $sql];
        }
        return $branches;
    }

    /**
     * @param string $table events or users
     * @param string $column The log column holding the row's id
     * @return string
     */
    private function ownedSql($table, $column)
    {
        return sprintf(
            'EXISTS (SELECT 1 FROM %1$s WHERE %1$s.id = %2$s'
            . ' AND %1$s.org_id = %3$d)',
            $table,
            $column,
            $this->orgId
        );
    }

    /**
     * @param bool[] $readable
     * @param string $class Event or User
     * @param array $owners [event or user id => row keys]
     */
    private function markOwned(array &$readable, $class, array $owners)
    {
        unset($owners[0]);
        if (empty($owners)) {
            return;
        }
        $model = $this->model($class);
        foreach (array_chunk(array_keys($owners), self::CHUNK) as $ids) {
            $owned = $model->find('column', [
                'conditions' => [
                    $model->alias . '.id' => $ids,
                    $model->alias . '.org_id' => $this->orgId,
                ],
                'fields' => [$model->alias . '.id'],
                'recursive' => -1,
                'callbacks' => false,
            ]);
            foreach ($owned as $id) {
                foreach ($owners[(int)$id] ?? [] as $key) {
                    $readable[$key] = true;
                }
            }
        }
    }

    /**
     * @param string $class
     * @param string $field
     * @param int[] $ids
     * @return array [id => $field]; ids of records that are gone are absent
     */
    private function column($class, $field, array $ids)
    {
        $model = $this->model($class);
        $values = [];
        foreach (array_chunk($ids, self::CHUNK) as $chunk) {
            $values += $model->find('list', [
                'conditions' => [$model->alias . '.id' => $chunk],
                'fields' => [
                    $model->alias . '.id',
                    $model->alias . '.' . $field,
                ],
                'recursive' => -1,
                'callbacks' => false,
            ]);
        }
        return $values;
    }

    /**
     * @param string $name
     * @return object
     */
    private function model($name)
    {
        if (!isset($this->models[$name])) {
            $this->models[$name] = ($this->loadModel)($name);
        }
        return $this->models[$name];
    }
}
