<?php
App::uses('ClassRegistry', 'Utility');
App::uses('Inflector', 'Utility');
App::uses('Model', 'Model');
App::uses('SchemaInspector', 'Migration');

/**
 * Folds each Legacy STIX galaxy (stix-2.0-<t>, stix-2.1-<t>) whose STIX galaxy
 * (stix-<t>, default) is in the database into that galaxy: its Galaxy Clusters
 * move, the cluster tags of each moved cluster become one tag under the new
 * name, and the emptied legacy galaxy is deleted. A second run finds nothing.
 *
 * Writes go through updateAll()/deleteAll() without callbacks: events and
 * attributes keep their timestamps and no tag notification is sent.
 */
class LegacyStixGalaxies
{
    const STIX_TYPES = [
        'acs-marking', 'attack-pattern', 'campaign', 'course-of-action',
        'intrusion-set', 'location', 'malware', 'threat-actor', 'tool',
        'vulnerability',
    ];

    const SPEC_VERSIONS = ['2.0', '2.1'];

    const SPEC_VERSION_KEY = 'spec_version';

    const BATCH = 500;

    const DELETE_CHUNK = 500;

    /**
     * The tables linking a tag to one owner, and the owner column: once a
     * merged tag's links point at the survivor, one owner may hold it twice.
     */
    const LINK_TABLES = [
        'event_tags' => 'event_id',
        'attribute_tags' => 'attribute_id',
        'event_report_tags' => 'event_report_id',
        'tag_collection_tags' => 'tag_collection_id',
        'favourite_tags' => 'user_id',
        'galaxy_cluster_relation_tags' => 'galaxy_cluster_relation_id',
        'template_tags' => 'template_id',
    ];

    const UUID_PATTERN = '[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}';

    /** @var SchemaInspector|null */
    private $inspector;

    /** @var array|null table => true if it has a `local` column, for every table with a tag_id column */
    private $tagIdTables;

    /** @var Model[] table => model, for the tables without one of their own */
    private $tableModels = [];

    /**
     * @param SchemaInspector|null $inspector
     */
    public function __construct($inspector = null)
    {
        $this->inspector = $inspector;
    }

    /**
     * @return string[] Every Legacy STIX galaxy type
     */
    public static function legacyTypes()
    {
        $types = [];
        foreach (self::SPEC_VERSIONS as $version) {
            foreach (self::STIX_TYPES as $objectType) {
                $types[] = self::legacyType($version, $objectType);
            }
        }
        return $types;
    }

    /**
     * @param string $type A galaxy or cluster type
     * @return string|null The STIX galaxy type a legacy type maps to
     *   (stix-2.1-malware: stix-malware), null for any other type
     */
    public static function stixType($type)
    {
        $parsed = self::parseLegacyType($type);
        return $parsed === null ? null : 'stix-' . $parsed[1];
    }

    /**
     * @param string $type A galaxy or cluster type
     * @return string|null The STIX version a legacy type names
     *   (stix-2.1-malware: 2.1), null for any other type
     */
    public static function specVersion($type)
    {
        $parsed = self::parseLegacyType($type);
        return $parsed === null ? null : $parsed[0];
    }

    /**
     * @param string $name A tag name
     * @return string|null The cluster tag name a legacy one maps to
     *   (misp-galaxy:stix-2.1-malware="<uuid>": misp-galaxy:stix-malware="<uuid>"),
     *   null for a tag of any other form
     */
    public static function stixTagName($name)
    {
        $parsed = self::parseLegacyTagName($name);
        return $parsed === null
            ? null
            : self::clusterTagName($parsed['type'], $parsed['uuid']);
    }

    /**
     * @param string $name A tag name
     * @return array|null {type, uuid}: the STIX galaxy type and the cluster
     *   uuid a legacy cluster tag names, null for a tag of any other form
     */
    public static function parseLegacyTagName($name)
    {
        $pattern = sprintf(
            '/^misp-galaxy:stix-(?:%s)-(%s)="(%s)"$/i',
            self::alternatives(self::SPEC_VERSIONS),
            self::alternatives(self::STIX_TYPES),
            self::UUID_PATTERN
        );
        if (!is_string($name) || !preg_match($pattern, $name, $matches)) {
            return null;
        }
        return [
            'type' => 'stix-' . strtolower($matches[1]),
            'uuid' => $matches[2],
        ];
    }

    /**
     * @param string $type
     * @param string $uuid
     * @return string
     */
    public static function clusterTagName($type, $uuid)
    {
        return sprintf('misp-galaxy:%s="%s"', $type, $uuid);
    }

    /**
     * Folds every Legacy STIX galaxy whose STIX galaxy is in the database, and
     * writes one log entry if anything changed or failed. A failure is logged,
     * not thrown: a failed write rolls back its batch and ends the run, and the
     * next run picks up from there.
     *
     * @return array legacy galaxy id => what became of it, for the galaxies
     *   folded ({galaxy, into, clusters, renamed, merged, deleted})
     */
    public function fold()
    {
        $report = [];
        try {
            $legacy = $this->model('Galaxy')->find('all', [
                'recursive' => -1,
                'callbacks' => false,
                'fields' => ['Galaxy.id', 'Galaxy.uuid', 'Galaxy.type'],
                'conditions' => ['Galaxy.type' => self::legacyTypes()],
                'order' => ['Galaxy.id' => 'ASC'],
            ]);
            if (empty($legacy)) {
                return [];
            }
            $legacy = array_column($legacy, 'Galaxy');
            $destinations = $this->stixGalaxies(array_map(function ($galaxy) {
                return self::stixType($galaxy['type']);
            }, $legacy));
            foreach ($legacy as $galaxy) {
                $stixType = self::stixType($galaxy['type']);
                if (!isset($destinations[$stixType])) {
                    continue;
                }
                $report[$galaxy['id']] = [
                    'galaxy' => $galaxy,
                    'into' => $destinations[$stixType],
                    'clusters' => 0,
                    'renamed' => 0,
                    'merged' => 0,
                    'deleted' => false,
                ];
                $this->foldGalaxy($galaxy, $report[$galaxy['id']]);
            }
        } catch (Throwable $e) {
            $this->log($report, $e->getMessage());
            return $report;
        }
        $this->log($report);
        return $report;
    }

    /**
     * What becomes of one batch of a legacy galaxy's clusters and of their
     * cluster tags.
     *
     * For each cluster uuid U of type t, the tags named after U under
     * stix-t, stix-2.0-t and stix-2.1-t become one tag named after U under
     * stix-t: the stix-t tag if there is one, else the tag named after the
     * cluster's current tag_name, else the oldest legacy one. The others are
     * merged into it.
     *
     * @param array $clusters [{id, uuid, type, tag_name}], in id order
     * @param string $legacyType The legacy galaxy's type
     * @param array $specVersionHeld cluster id => true, for the clusters with
     *   a spec_version element already
     * @param array $tags [{id, name}]: the tags named after these clusters
     *   under any of the three types
     * @return array {
     *   clusters: cluster id => {type, tag_name},
     *   spec_versions: cluster id => version, for the clusters without one,
     *   renames: tag id => new name,
     *   merges: merged tag id => survivor tag id,
     * }
     */
    public static function plan(array $clusters, $legacyType, array $specVersionHeld, array $tags)
    {
        $stixType = self::stixType($legacyType);
        $tagsByName = [];
        foreach ($tags as $tag) {
            $tagsByName[strtolower($tag['name'])] = $tag;
        }
        $plan = ['clusters' => [], 'spec_versions' => [], 'renames' => [], 'merges' => []];
        $seen = [];
        foreach ($clusters as $cluster) {
            $id = (int)$cluster['id'];
            $tagName = self::clusterTagName($stixType, $cluster['uuid']);
            $plan['clusters'][$id] = ['type' => $stixType, 'tag_name' => $tagName];
            if (!isset($specVersionHeld[$id])) {
                $plan['spec_versions'][$id] = self::specVersion($cluster['type'])
                    ?: self::specVersion($legacyType);
            }
            $uuid = strtolower($cluster['uuid']);
            if (isset($seen[$uuid])) {
                continue;
            }
            $seen[$uuid] = true;
            $namesakes = self::namesakeTags($cluster['uuid'], $stixType, $tagsByName);
            if (empty($namesakes)) {
                continue;
            }
            $survivor = self::survivor($namesakes, $stixType, $cluster['tag_name']);
            if (strtolower($survivor['name']) !== strtolower($tagName)) {
                $plan['renames'][(int)$survivor['id']] = $tagName;
            }
            foreach ($namesakes as $tag) {
                if ((int)$tag['id'] !== (int)$survivor['id']) {
                    $plan['merges'][(int)$tag['id']] = (int)$survivor['id'];
                }
            }
        }
        return $plan;
    }

    /**
     * The link rows to delete so that each owner holds a tag once: the global
     * row is kept over a local one, then the oldest.
     *
     * @param array $rows [{id, <owner>, tag_id, local?}]: rows of one link
     *   table sharing an owner and a tag with another row
     * @param string $owner
     * @return int[] ids
     */
    public static function redundantLinks(array $rows, $owner)
    {
        $groups = [];
        foreach ($rows as $row) {
            $groups[$row[$owner] . ':' . $row['tag_id']][(int)$row['id']] = $row;
        }
        $redundant = [];
        foreach ($groups as $group) {
            usort($group, function ($a, $b) {
                return [empty($a['local']) ? 0 : 1, (int)$a['id']]
                    <=> [empty($b['local']) ? 0 : 1, (int)$b['id']];
            });
            foreach (array_slice($group, 1) as $row) {
                $redundant[] = (int)$row['id'];
            }
        }
        sort($redundant);
        return $redundant;
    }

    /**
     * Server push rules filter on local tag ids: a merged tag's id is
     * replaced by its survivor's.
     *
     * @param mixed $rules A server's decoded push_rules
     * @param array $merges merged tag id => survivor tag id
     * @return array|null The rewritten rules, null when nothing changed
     */
    public static function rewritePushRules($rules, array $merges)
    {
        if (!is_array($rules) || empty($rules['tags']) || !is_array($rules['tags'])) {
            return null;
        }
        $changed = false;
        foreach ($rules['tags'] as $operator => $ids) {
            if (!is_array($ids)) {
                continue;
            }
            $replaced = [];
            foreach ($ids as $tagId) {
                if (is_numeric($tagId) && isset($merges[(int)$tagId])) {
                    $survivor = $merges[(int)$tagId];
                    $tagId = is_string($tagId) ? (string)$survivor : $survivor;
                    $changed = true;
                }
                if (!in_array($tagId, $replaced, true)) {
                    $replaced[] = $tagId;
                }
            }
            $rules['tags'][$operator] = $replaced;
        }
        return $changed ? $rules : null;
    }

    /**
     * @param string $name
     * @return Model
     */
    protected function model($name)
    {
        return ClassRegistry::init($name);
    }

    /**
     * A model over any table, without associations or callbacks.
     *
     * @param string $table
     * @return Model
     */
    protected function tableModel($table)
    {
        if (!isset($this->tableModels[$table])) {
            $this->tableModels[$table] = new Model([
                'table' => $table,
                'name' => 'LegacyStix' . Inflector::camelize($table),
                'ds' => $this->model('Tag')->useDbConfig,
            ]);
        }
        return $this->tableModels[$table];
    }

    /**
     * @param string $version
     * @param string $objectType
     * @return string stix-<version>-<objectType>
     */
    private static function legacyType($version, $objectType)
    {
        return 'stix-' . $version . '-' . $objectType;
    }

    /**
     * @param string $type
     * @return array|null [version, object type]
     */
    private static function parseLegacyType($type)
    {
        $pattern = sprintf(
            '/^stix-(%s)-(%s)$/',
            self::alternatives(self::SPEC_VERSIONS),
            self::alternatives(self::STIX_TYPES)
        );
        if (!is_string($type) || !preg_match($pattern, $type, $matches)) {
            return null;
        }
        return [$matches[1], $matches[2]];
    }

    /**
     * @param string[] $values
     * @return string A regex alternation matching any of them literally
     */
    private static function alternatives(array $values)
    {
        return implode('|', array_map(function ($value) {
            return preg_quote($value, '/');
        }, $values));
    }

    /**
     * @param string $stixType stix-<t>
     * @return string[] The types a cluster tag of type t may be named after:
     *   stix-<t>, stix-2.0-<t>, stix-2.1-<t>
     */
    private static function namesakeTypes($stixType)
    {
        $objectType = substr($stixType, strlen('stix-'));
        $types = [$stixType];
        foreach (self::SPEC_VERSIONS as $version) {
            $types[] = self::legacyType($version, $objectType);
        }
        return $types;
    }

    /**
     * @param string $uuid A cluster uuid
     * @param string $stixType
     * @param array $tagsByName lower-cased name => tag
     * @return array type => tag, for the tags named after the cluster under
     *   one of namesakeTypes()
     */
    private static function namesakeTags($uuid, $stixType, array $tagsByName)
    {
        $namesakes = [];
        foreach (self::namesakeTypes($stixType) as $type) {
            $name = strtolower(self::clusterTagName($type, $uuid));
            if (isset($tagsByName[$name])) {
                $namesakes[$type] = $tagsByName[$name];
            }
        }
        return $namesakes;
    }

    /**
     * @param array $namesakes namesakeTags()'s, not empty
     * @param string $stixType
     * @param string $currentTagName The cluster's tag_name before the move
     * @return array The tag the namesakes become
     */
    private static function survivor(array $namesakes, $stixType, $currentTagName)
    {
        if (isset($namesakes[$stixType])) {
            return $namesakes[$stixType];
        }
        foreach ($namesakes as $tag) {
            if (strtolower($tag['name']) === strtolower((string)$currentTagName)) {
                return $tag;
            }
        }
        usort($namesakes, function ($a, $b) {
            return (int)$a['id'] <=> (int)$b['id'];
        });
        return $namesakes[0];
    }

    /**
     * @param string[] $types STIX galaxy types
     * @return array type => id of the default galaxy of that type
     */
    public function stixGalaxies(array $types)
    {
        $galaxies = $this->model('Galaxy')->find('all', [
            'recursive' => -1,
            'callbacks' => false,
            'fields' => ['Galaxy.id', 'Galaxy.type'],
            'conditions' => [
                'Galaxy.type' => array_values(array_unique($types)),
                'Galaxy.default' => true,
            ],
            'order' => ['Galaxy.id' => 'ASC'],
        ]);
        $ids = [];
        foreach ($galaxies as $galaxy) {
            if (!isset($ids[$galaxy['Galaxy']['type']])) {
                $ids[$galaxy['Galaxy']['type']] = (int)$galaxy['Galaxy']['id'];
            }
        }
        return $ids;
    }

    /**
     * Moves every cluster of a legacy galaxy, batch by batch, then deletes the
     * galaxy if no cluster is left in it.
     *
     * @param array $galaxy {id, uuid, type}
     * @param array $outcome {into, clusters, renamed, merged, deleted}, counted
     *   up as the batches are written, so a failure leaves what was done
     * @return void
     * @throws Throwable
     */
    private function foldGalaxy(array $galaxy, array &$outcome)
    {
        $GalaxyCluster = $this->model('GalaxyCluster');
        $lastId = 0;
        do {
            $clusters = $GalaxyCluster->find('all', [
                'recursive' => -1,
                'callbacks' => false,
                'fields' => [
                    'GalaxyCluster.id', 'GalaxyCluster.uuid',
                    'GalaxyCluster.type', 'GalaxyCluster.tag_name',
                ],
                'conditions' => [
                    'GalaxyCluster.galaxy_id' => $galaxy['id'],
                    'GalaxyCluster.id >' => $lastId,
                ],
                'order' => ['GalaxyCluster.id' => 'ASC'],
                'limit' => self::BATCH,
            ]);
            if (empty($clusters)) {
                break;
            }
            $clusters = array_column($clusters, 'GalaxyCluster');
            $lastId = (int)end($clusters)['id'];
            $plan = self::plan(
                $clusters,
                $galaxy['type'],
                $this->specVersionHeld(array_column($clusters, 'id')),
                $this->clusterTags($clusters, self::stixType($galaxy['type']))
            );
            $this->apply($plan, $outcome['into']);
            $outcome['clusters'] += count($plan['clusters']);
            $outcome['renamed'] += count($plan['renames']);
            $outcome['merged'] += count($plan['merges']);
        } while (count($clusters) === self::BATCH);

        $left = $GalaxyCluster->find('first', [
            'recursive' => -1,
            'callbacks' => false,
            'fields' => ['GalaxyCluster.id'],
            'conditions' => ['GalaxyCluster.galaxy_id' => $galaxy['id']],
        ]);
        if (empty($left)) {
            // Not delete(): Galaxy::beforeDelete() deletes the galaxy's clusters
            $this->check(
                $this->model('Galaxy')->deleteAll(['Galaxy.id' => $galaxy['id']], false, false),
                'galaxies'
            );
            $outcome['deleted'] = true;
        }
    }

    /**
     * @param int[] $clusterIds
     * @return array cluster id => true, for the clusters with a spec_version
     */
    private function specVersionHeld(array $clusterIds)
    {
        $held = $this->model('GalaxyElement')->find('column', [
            'recursive' => -1,
            'callbacks' => false,
            'fields' => ['GalaxyElement.galaxy_cluster_id'],
            'conditions' => [
                'GalaxyElement.galaxy_cluster_id' => $clusterIds,
                'GalaxyElement.key' => self::SPEC_VERSION_KEY,
            ],
        ]);
        return array_fill_keys(array_map('intval', $held), true);
    }

    /**
     * @param array $clusters
     * @param string $stixType
     * @return array [{id, name}]: the tags named after the clusters under
     *   the STIX type or either legacy type
     */
    private function clusterTags(array $clusters, $stixType)
    {
        $names = [];
        foreach ($clusters as $cluster) {
            foreach (self::namesakeTypes($stixType) as $type) {
                $names[] = self::clusterTagName($type, $cluster['uuid']);
            }
        }
        $Tag = $this->model('Tag');
        $tags = $Tag->find('all', [
            'recursive' => -1,
            'callbacks' => false,
            'fields' => ['Tag.id', 'Tag.name'],
            'conditions' => $Tag->nameCondition(array_values(array_unique($names))),
        ]);
        return array_column($tags, 'Tag');
    }

    /**
     * One batch's plan, in one transaction.
     *
     * @param array $plan plan()'s
     * @param int $stixGalaxyId
     * @return void
     * @throws Throwable
     */
    private function apply(array $plan, $stixGalaxyId)
    {
        $GalaxyCluster = $this->model('GalaxyCluster');
        $db = $GalaxyCluster->getDataSource();
        $db->begin();
        try {
            foreach ($plan['clusters'] as $id => $change) {
                $this->check($GalaxyCluster->updateAll([
                    'GalaxyCluster.galaxy_id' => (int)$stixGalaxyId,
                    'GalaxyCluster.type' => $db->value($change['type'], 'string'),
                    'GalaxyCluster.tag_name' => $db->value($change['tag_name'], 'string'),
                    'GalaxyCluster.collection_uuid' => $db->value('', 'string'),
                ], ['GalaxyCluster.id' => $id]), 'galaxy_clusters');
            }
            if (!empty($plan['spec_versions'])) {
                $GalaxyElement = $this->model('GalaxyElement');
                $rows = [];
                foreach ($plan['spec_versions'] as $clusterId => $version) {
                    $rows[] = [$clusterId, self::SPEC_VERSION_KEY, $version];
                }
                $this->check($GalaxyElement->getDataSource()->insertMulti(
                    $GalaxyElement->table,
                    ['galaxy_cluster_id', 'key', 'value'],
                    $rows
                ), 'galaxy_elements');
            }
            if (!empty($plan['merges'])) {
                $this->mergeTags($plan['merges']);
            }
            $Tag = $this->model('Tag');
            foreach ($plan['renames'] as $tagId => $name) {
                $this->check($Tag->updateAll(
                    ['Tag.name' => $Tag->getDataSource()->value($name, 'string')],
                    ['Tag.id' => $tagId]
                ), 'tags');
            }
        } catch (Throwable $e) {
            $db->rollback();
            throw $e;
        }
        $db->commit();
    }

    /**
     * Every tag_id column is re-pointed from each merged tag to its survivor,
     * link rows that became duplicates are collapsed, push rules rewritten,
     * and the merged tags deleted.
     *
     * @param array $merges merged tag id => survivor tag id
     * @return void
     * @throws RuntimeException
     */
    private function mergeTags(array $merges)
    {
        $bySurvivor = [];
        foreach ($merges as $merged => $survivor) {
            $bySurvivor[$survivor][] = $merged;
        }
        $tables = $this->tagIdTables();
        foreach (array_keys($tables) as $table) {
            $Link = $this->tableModel($table);
            foreach ($bySurvivor as $survivor => $mergedIds) {
                $this->check($Link->updateAll(
                    [$Link->alias . '.tag_id' => (int)$survivor],
                    [$Link->alias . '.tag_id' => $mergedIds]
                ), $table);
            }
        }
        foreach (self::LINK_TABLES as $table => $owner) {
            if (isset($tables[$table])) {
                $this->collapseDuplicateLinks($table, $owner, $tables[$table], array_keys($bySurvivor));
            }
        }
        $this->rewriteServerPushRules($merges);
        $this->check(
            $this->model('Tag')->deleteAll(['Tag.id' => array_keys($merges)], false, false),
            'tags'
        );
    }

    /**
     * @param string $table
     * @param string $owner
     * @param bool $hasLocal
     * @param int[] $tagIds
     * @return void
     * @throws RuntimeException
     */
    private function collapseDuplicateLinks($table, $owner, $hasLocal, array $tagIds)
    {
        $Link = $this->tableModel($table);
        $alias = $Link->alias;
        $fields = ["$alias.id", "$alias.$owner", "$alias.tag_id"];
        if ($hasLocal) {
            $fields[] = "$alias.local";
        }
        $rows = $Link->find('all', [
            'recursive' => -1,
            'callbacks' => false,
            'fields' => $fields,
            'joins' => [[
                'table' => $Link->table,
                'alias' => 'Sibling',
                'type' => 'INNER',
                'conditions' => [
                    "Sibling.$owner = $alias.$owner",
                    "Sibling.tag_id = $alias.tag_id",
                    "Sibling.id != $alias.id",
                ],
            ]],
            'conditions' => ["$alias.tag_id" => $tagIds],
        ]);
        $redundant = self::redundantLinks(array_column($rows, $alias), $owner);
        foreach (array_chunk($redundant, self::DELETE_CHUNK) as $chunk) {
            $this->check($Link->deleteAll(["$alias.id" => $chunk], false, false), $table);
        }
    }

    /**
     * @param array $merges merged tag id => survivor tag id
     * @return void
     * @throws RuntimeException
     */
    private function rewriteServerPushRules(array $merges)
    {
        $Server = $this->model('Server');
        $servers = $Server->find('all', [
            'recursive' => -1,
            'callbacks' => false,
            'fields' => ['Server.id', 'Server.push_rules'],
            'conditions' => ['Server.push_rules LIKE' => '%"tags"%'],
        ]);
        foreach ($servers as $server) {
            $rules = self::rewritePushRules(
                json_decode((string)$server['Server']['push_rules'], true),
                $merges
            );
            if ($rules === null) {
                continue;
            }
            $this->check($Server->updateAll(
                ['Server.push_rules' => $Server->getDataSource()->value(json_encode($rules), 'string')],
                ['Server.id' => $server['Server']['id']]
            ), 'servers');
        }
    }

    /**
     * @return array table => true if it has a `local` column, for every table
     *   with a tag_id column
     */
    private function tagIdTables()
    {
        if ($this->tagIdTables === null) {
            $inspector = $this->inspector();
            $this->tagIdTables = [];
            foreach ($inspector->tables() as $table) {
                if ($inspector->hasColumn($table, 'tag_id')) {
                    $this->tagIdTables[$table] = $inspector->hasColumn($table, 'local');
                }
            }
        }
        return $this->tagIdTables;
    }

    /**
     * @return SchemaInspector
     */
    private function inspector()
    {
        if ($this->inspector === null) {
            $this->inspector = new SchemaInspector($this->model('Tag')->getDataSource());
        }
        return $this->inspector;
    }

    /**
     * @param mixed $result
     * @param string $table
     * @return void
     * @throws RuntimeException
     */
    private function check($result, $table)
    {
        if ($result === false) {
            throw new RuntimeException(sprintf('Could not write to %s.', $table));
        }
    }

    /**
     * One entry for the run, if it changed anything or failed. A failed run's
     * is an error entry, listing what the run changed before it stopped.
     *
     * @param array $report fold()'s
     * @param string|null $error Why the run stopped, if it did
     * @return void
     */
    private function log(array $report, $error = null)
    {
        $lines = [];
        $moved = 0;
        foreach ($report as $id => $outcome) {
            if ($outcome['clusters'] === 0 && !$outcome['deleted']) {
                continue;
            }
            $moved += $outcome['clusters'];
            $lines[] = __(
                '%s (id %s, uuid %s) into galaxy %s: %s clusters moved, %s tags renamed, %s tags merged; %s',
                $outcome['galaxy']['type'],
                $id,
                $outcome['galaxy']['uuid'],
                $outcome['into'],
                $outcome['clusters'],
                $outcome['renamed'],
                $outcome['merged'],
                $outcome['deleted'] ? __('galaxy deleted') : __('galaxy kept: it still holds clusters')
            );
        }
        if ($error !== null) {
            $title = __('Could not fold the Legacy STIX galaxies into the STIX galaxies: %s', $error);
            $this->model('Log')->createLogEntry('SYSTEM', 'error', 'Galaxy', 0, $title, implode("\n", $lines));
            return;
        }
        if (empty($lines)) {
            return;
        }
        $title = __(
            'Folded %s Legacy STIX galaxies into the STIX galaxies: %s clusters moved',
            count($lines),
            $moved
        );
        $this->model('Log')->createLogEntry('SYSTEM', 'update', 'Galaxy', 0, $title, implode("\n", $lines));
    }
}
