<?php
App::uses('EventOverviewTool', 'Tools/EventOverview');

/**
 * The analyst data on the event Timeline tab: notes, opinions and
 * relationships on the events, their attributes, objects and reports, and
 * the replies to those at any depth. An entry is one instant, when it was
 * written or, on the timestamp basis, last modified.
 *
 * Entries on the events' records are read in SQL scoped to the events, the
 * record passing its own read conditions; replies are walked level by level
 * from the entries that have some. Every entry passes the analyst data read
 * conditions. Nothing is cached: writing analyst data leaves the event's
 * timestamp as it was.
 */
class EventTimelineAnalystTool
{
    const TYPES = ['Note' => 'notes', 'Opinion' => 'opinions', 'Relationship' => 'relationships'];

    const TARGETS = ['Event', 'Attribute', 'Object', 'EventReport'];

    const TEXT_MAX = 200;

    const IN_CHUNK = 1000;

    // Typed NULLs: PostgreSQL resolves a UNION pair by pair, and a bare NULL as text
    const NULL_INT = 'NULLIF(0, 0)';

    const NULL_TEXT = "NULLIF('', '')";

    /** @var EventOverviewTool */
    private $overview;

    /** @var DboSource */
    private $db;

    /** @var array user id => read conditions as SQL */
    private $acl = [];

    /** @var array walk key => replies */
    private $walked = [];

    public function __construct(EventOverviewTool $overview)
    {
        $this->overview = $overview;
        $this->db = ClassRegistry::init('MispAttribute')->getDataSource();
    }

    /**
     * Entries per event and per UTC day.
     *
     * @param array $user
     * @param int[] $eventIds
     * @param string $column 'created' or 'modified'
     * @return array days (day => n), events (event id => n), total
     */
    public function tally(array $user, array $eventIds, $column)
    {
        $tally = ['days' => [], 'events' => [], 'total' => 0];
        if (empty($eventIds)) {
            return $tally;
        }
        $params = [];
        $union = $this->union($user, $eventIds, $column, 'days', [], $params);
        $add = function ($eventId, $day, $n) use (&$tally) {
            $tally['days'][$day] = ($tally['days'][$day] ?? 0) + $n;
            $tally['events'][$eventId] = ($tally['events'][$eventId] ?? 0) + $n;
            $tally['total'] += $n;
        };
        foreach ($this->rows("SELECT u.event_id, u.d, COUNT(*) AS n FROM ($union) u GROUP BY u.event_id, u.d", $params) as $r) {
            $add((int)$r['event_id'], self::day($r['d']), (int)$r['n']);
        }
        foreach ($this->replies($user, $eventIds) as $reply) {
            $add((int)$reply['event_id'], intdiv(self::seconds($reply[$column]), 86400), 1);
        }
        return $tally;
    }

    /**
     * Entries placed between $lower and $upper (seconds, inclusive), earliest
     * first, at most $limit + 1 of them, each with its start `s` in
     * microseconds.
     *
     * @param array $user
     * @param int[] $eventIds
     * @param string $column 'created' or 'modified'
     * @param int $lower
     * @param int $upper
     * @param string|null $q
     * @param int $limit
     * @return array
     */
    public function rowsInWindow(array $user, array $eventIds, $column, $lower, $upper, $q, $limit)
    {
        if (empty($eventIds)) {
            return [];
        }
        $filter = self::filter($lower, $upper, $q);
        $params = [];
        $union = $this->union($user, $eventIds, $column, 'rows', $filter, $params);
        $rows = $this->rows("SELECT * FROM ($union) u ORDER BY u.placed_at, u.t, u.id LIMIT " . ((int)$limit + 1), $params);
        $rows = array_merge($rows, $this->repliesInWindow($user, $eventIds, $column, $filter));
        foreach ($rows as &$row) {
            $row['s'] = self::seconds($row[$column]) * 1000000;
        }
        unset($row);
        usort($rows, function ($a, $b) {
            return [$a['s'], $a['t'], (int)$a['id']] <=> [$b['s'], $b['t'], (int)$b['id']];
        });
        return array_slice($rows, 0, (int)$limit + 1);
    }

    /**
     * How many entries rowsInWindow() would return without a limit.
     */
    public function countInWindow(array $user, array $eventIds, $column, $lower, $upper, $q)
    {
        if (empty($eventIds)) {
            return 0;
        }
        $filter = self::filter($lower, $upper, $q);
        $params = [];
        $union = $this->union($user, $eventIds, $column, 'rows', $filter, $params);
        $n = (int)($this->rows("SELECT COUNT(*) AS n FROM ($union) u", $params)[0]['n'] ?? 0);
        return $n + count($this->repliesInWindow($user, $eventIds, $column, $filter));
    }

    /**
     * The timeline items of rows from rowsInWindow(): labels cut, the
     * attribute an entry is on given its value, the organisation named, and
     * a relationship's other end named when the user may see it.
     *
     * @param array $user
     * @param array $rows
     * @param string $column 'created' or 'modified'
     * @return array items, in the order of $rows
     */
    public function items(array $user, array $rows, $column)
    {
        $rows = $this->withTargetValues($rows);
        $orgs = $this->orgNames(array_column($rows, 'orgc_uuid'));
        $related = $this->related($user, $rows);
        $items = [];
        foreach ($rows as $row) {
            $item = self::item($row, $column);
            $item['org'] = $orgs[$row['orgc_uuid'] ?? ''] ?? null;
            if ($row['t'] === 'Relationship') {
                $item['related'] = $related[($row['rel_target_type'] ?? '') . ':' . ($row['rel_target_uuid'] ?? '')] ?? null;
            }
            $items[] = $item;
        }
        return $items;
    }

    /**
     * One row as the timeline draws it.
     *
     * @param array $row A row of rowsInWindow(), its target's values resolved
     * @param string $column 'created' or 'modified'
     * @return array
     */
    public static function item(array $row, $column)
    {
        $type = $row['t'];
        $at = self::seconds($row[$column]) * 1000000;
        $item = [
            'kind' => 'analyst',
            'analyst_type' => $type,
            'id' => (int)$row['id'],
            'uuid' => $row['uuid'],
            'event_id' => (int)$row['event_id'],
            'label' => self::cut($type === 'Relationship' ? ($row['rel_type'] ?? '') : ($row['body'] ?? '')),
            'opinion' => $type === 'Opinion' && isset($row['opinion']) ? (int)$row['opinion'] : null,
            'related' => null,
            'authors' => self::cut($row['authors'] ?? ''),
            'created' => self::seconds($row['created']) * 1000000,
            'modified' => self::seconds($row['modified']) * 1000000,
            'start' => $at,
            'end' => $at,
            'target' => self::target($row),
        ];
        if (!empty($row['parent_uuid'])) {
            $item['parent'] = [
                'type' => $row['parent_type'],
                'uuid' => $row['parent_uuid'],
                'label' => self::cut($row['parent_label'] ?? ''),
            ];
        }
        return $item;
    }

    /**
     * The record an entry, or the thread a reply is in, hangs on.
     */
    public static function target(array $row)
    {
        $type = $row['target_type'];
        $target = [
            'type' => $type,
            'id' => (int)$row['target_id'],
            'uuid' => $row['target_uuid'],
            'label' => self::cut($row['target_name'] ?? ''),
        ];
        if ($type === 'Attribute') {
            $value = (string)($row['target_value1'] ?? '');
            if ((string)($row['target_value2'] ?? '') !== '') {
                $value .= '|' . $row['target_value2'];
            }
            $target['label'] = self::cut($value);
            $target['attribute_type'] = $row['target_name'];
            $target['object_id'] = (int)($row['target_object_id'] ?? 0);
            if (!empty($row['target_relation'])) {
                $target['relation'] = $row['target_relation'];
            }
        }
        return $target;
    }

    /**
     * The entries' window and search, as union() reads them.
     */
    public static function filter($lower, $upper, $q)
    {
        $q = $q === null ? '' : trim((string)$q);
        return [
            'from' => gmdate('Y-m-d H:i:s', (int)$lower),
            'to' => gmdate('Y-m-d H:i:s', (int)$upper),
            'q' => $q === '' ? null : $q,
        ];
    }

    /**
     * Every type's entries on every kind of target, as one UNION ALL.
     *
     * @param string $select 'rows' (the columns an item needs) or 'days'
     *        (event_id, d: the UTC day)
     * @param array $filter from, to, q (see filter()); replied (only entries
     *        that have replies)
     * @param array $params The statement's parameters, appended to
     * @return string
     */
    private function union(array $user, array $eventIds, $column, $select, array $filter, array &$params)
    {
        $parts = [];
        foreach (array_keys(self::TYPES) as $type) {
            foreach (self::TARGETS as $target) {
                $parts[] = $this->branch($user, $type, $target, $eventIds, $column, $select, $filter, $params);
            }
        }
        return implode(' UNION ALL ', $parts);
    }

    private function branch(array $user, $type, $target, array $eventIds, $column, $select, array $filter, array &$params)
    {
        $acl = $this->acl($user);
        $db = $this->db;
        $x = $db->name($type);
        $a = $db->name('Attribute');
        $o = $db->name('Object');
        $e = $db->name('Event');
        $r = $db->name('EventReport');
        $in = implode(', ', array_map('intval', $eventIds));
        $table = self::TYPES[$type];

        if ($target === 'Event') {
            $join = "JOIN events $e ON $e.uuid = $x.object_uuid";
            $where = "$e.id IN ($in)";
            $targetColumns = ["$e.id", "$e.id", "$e.uuid", "$e.info", self::NULL_INT, self::NULL_INT, self::NULL_INT, self::NULL_TEXT];
            $name = "$e.info";
        } elseif ($target === 'Attribute') {
            $join = "JOIN attributes $a ON $a.uuid = $x.object_uuid"
                . " JOIN events $e ON $e.id = $a.event_id"
                . " LEFT JOIN objects $o ON $o.id = $a.object_id";
            $where = "$a.event_id IN ($in) AND $a.deleted = FALSE"
                . " AND ($a.object_id = 0 OR $o.deleted = FALSE) AND " . $acl['Attribute'];
            $targetColumns = ["$a.event_id", "$a.id", "$a.uuid", "$a.type", "$a.value1_id", "$a.value2_id",
                "$a.object_id", "$a.object_relation"];
            $name = null;
        } elseif ($target === 'Object') {
            $join = "JOIN objects $o ON $o.uuid = $x.object_uuid JOIN events $e ON $e.id = $o.event_id";
            $where = "$o.event_id IN ($in) AND $o.deleted = FALSE AND " . $acl['Object'];
            $targetColumns = ["$o.event_id", "$o.id", "$o.uuid", "$o.name", self::NULL_INT, self::NULL_INT, self::NULL_INT, self::NULL_TEXT];
            $name = "$o.name";
        } else {
            $join = "JOIN event_reports $r ON $r.uuid = $x.object_uuid JOIN events $e ON $e.id = $r.event_id";
            $where = "$r.event_id IN ($in) AND $r.deleted = FALSE AND " . $acl['EventReport'];
            $targetColumns = ["$r.event_id", "$r.id", "$r.uuid", "$r.name", self::NULL_INT, self::NULL_INT, self::NULL_INT, self::NULL_TEXT];
            $name = "$r.name";
        }

        if ($select === 'days') {
            $columns = $targetColumns[0] . " AS event_id, CAST($x.$column AS DATE) AS d";
        } else {
            $aliases = ['event_id', 'target_id', 'target_uuid', 'target_name', 'target_v1', 'target_v2',
                'target_object_id', 'target_relation'];
            $columns = self::entryColumns($type, $x) . ", $x.$column AS placed_at, '$target' AS target_type";
            foreach ($targetColumns as $i => $sql) {
                $columns .= ", $sql AS " . $aliases[$i];
            }
        }

        $sql = "SELECT $columns FROM $table $x $join WHERE $x.object_type = '$target' AND $where AND " . $acl[$type];
        if (isset($filter['from'])) {
            $sql .= " AND $x.$column >= ? AND $x.$column <= ?";
            $params[] = $filter['from'];
            $params[] = $filter['to'];
        }
        if (!empty($filter['q'])) {
            $like = '%' . self::escapeLike(mb_strtolower($filter['q'])) . '%';
            $match = ['LOWER(' . self::textColumn($type, $x) . ') LIKE ?'];
            $params[] = $like;
            if ($name === null) {
                $dictionary = ClassRegistry::init('AttributeValue');
                $raw = '%' . self::escapeLike($filter['q']) . '%';
                $match[] = $dictionary->likeCondition('Attribute.value1_id', $raw)->value;
                $match[] = $dictionary->likeCondition('Attribute.value2_id', $raw)->value;
            } else {
                $match[] = "LOWER($name) LIKE ?";
                $params[] = $like;
            }
            $sql .= ' AND (' . implode(' OR ', $match) . ')';
        }
        if (!empty($filter['replied'])) {
            $replied = [];
            foreach (self::TYPES as $childType => $childTable) {
                $replied[] = "EXISTS (SELECT 1 FROM $childTable c WHERE c.object_uuid = $x.uuid AND c.object_type = '$type')";
            }
            $sql .= ' AND (' . implode(' OR ', $replied) . ')';
        }
        return $sql;
    }

    /**
     * The entry's own columns, the same in every type's SELECT.
     */
    private static function entryColumns($type, $x)
    {
        $relationship = $type === 'Relationship';
        $body = $relationship ? self::NULL_TEXT
            : 'SUBSTRING(' . self::textColumn($type, $x) . ', 1, ' . (self::TEXT_MAX + 1) . ')';
        return "'$type' AS t, $x.id AS id, $x.uuid AS uuid, $x.created AS created, $x.modified AS modified,"
            . " $x.authors AS authors, $x.orgc_uuid AS orgc_uuid, $body AS body,"
            . ' ' . ($type === 'Opinion' ? "$x.opinion" : self::NULL_INT) . ' AS opinion,'
            . ' ' . ($relationship ? "$x.relationship_type" : self::NULL_TEXT) . ' AS rel_type,'
            . ' ' . ($relationship ? "$x.related_object_type" : self::NULL_TEXT) . ' AS rel_target_type,'
            . ' ' . ($relationship ? "$x.related_object_uuid" : self::NULL_TEXT) . ' AS rel_target_uuid';
    }

    /**
     * The column a search reads: a note's text, an opinion's comment, a
     * relationship's type.
     */
    private static function textColumn($type, $x)
    {
        return $x . '.' . ['Note' => 'note', 'Opinion' => 'comment', 'Relationship' => 'relationship_type'][$type];
    }

    /**
     * The replies at any depth to the entries on the events' records, each
     * carrying the record its thread hangs on and what it replies to.
     */
    private function replies(array $user, array $eventIds)
    {
        $key = (int)$user['id'] . ':' . implode(',', $eventIds);
        if (isset($this->walked[$key])) {
            return $this->walked[$key];
        }
        $params = [];
        $union = $this->union($user, $eventIds, 'created', 'rows', ['replied' => true], $params);
        $frontier = [];
        foreach ($this->rows("SELECT * FROM ($union) u", $params) as $row) {
            $frontier[$row['uuid']] = $row;
        }
        $seen = array_fill_keys(array_keys($frontier), true);
        $acl = $this->acl($user);
        $replies = [];
        while (!empty($frontier)) {
            $next = [];
            foreach (array_chunk(array_keys($frontier), self::IN_CHUNK) as $chunk) {
                foreach (self::TYPES as $type => $table) {
                    $x = $this->db->name($type);
                    $sql = 'SELECT ' . self::entryColumns($type, $x)
                        . ", $x.object_uuid AS parent_uuid, $x.object_type AS parent_type"
                        . " FROM $table $x WHERE $x.object_uuid IN (" . implode(', ', array_fill(0, count($chunk), '?')) . ')'
                        . " AND $x.object_type IN ('Note', 'Opinion', 'Relationship') AND " . $acl[$type];
                    foreach ($this->rows($sql, $chunk) as $row) {
                        $parent = $frontier[$row['parent_uuid']] ?? null;
                        if ($parent === null || $parent['t'] !== $row['parent_type'] || isset($seen[$row['uuid']])) {
                            continue;
                        }
                        $seen[$row['uuid']] = true;
                        foreach (['event_id', 'target_type', 'target_id', 'target_uuid', 'target_name', 'target_v1',
                            'target_v2', 'target_object_id', 'target_relation'] as $inherited) {
                            $row[$inherited] = $parent[$inherited];
                        }
                        $row['parent_label'] = self::entryText($parent);
                        $replies[] = $row;
                        $next[$row['uuid']] = $row;
                    }
                }
            }
            $frontier = $next;
        }
        $this->walked[$key] = $this->withTargetValues($replies);
        return $this->walked[$key];
    }

    /**
     * The replies in the window that match the search, as rowsInWindow()
     * rows: a search matches the reply's text or what its thread is on.
     */
    private function repliesInWindow(array $user, array $eventIds, $column, array $filter)
    {
        $from = self::seconds($filter['from']);
        $to = self::seconds($filter['to']);
        $q = $filter['q'] === null ? null : mb_strtolower($filter['q']);
        $out = [];
        foreach ($this->replies($user, $eventIds) as $row) {
            $at = self::seconds($row[$column]);
            if ($at < $from || $at > $to) {
                continue;
            }
            if ($q !== null) {
                $haystack = [self::entryText($row), (string)($row['target_name'] ?? ''),
                    (string)($row['target_value1'] ?? ''), (string)($row['target_value2'] ?? '')];
                $found = false;
                foreach ($haystack as $text) {
                    if ($text !== '' && mb_strpos(mb_strtolower($text), $q) !== false) {
                        $found = true;
                        break;
                    }
                }
                if (!$found) {
                    continue;
                }
            }
            $out[] = $row;
        }
        return $out;
    }

    /**
     * What an entry says, as a reply's parent is named.
     */
    private static function entryText(array $row)
    {
        if ($row['t'] === 'Relationship') {
            return (string)($row['rel_type'] ?? '');
        }
        if ($row['t'] === 'Opinion' && (string)($row['body'] ?? '') === '' && isset($row['opinion'])) {
            return (string)$row['opinion'] . '/100';
        }
        return (string)($row['body'] ?? '');
    }

    /**
     * Rows given target_value1 / target_value2 for an attribute target, read
     * from the value dictionary; the value ids, which never leave the
     * instance, dropped.
     */
    private function withTargetValues(array $rows)
    {
        $ids = [];
        foreach ($rows as $row) {
            foreach (['target_v1', 'target_v2'] as $key) {
                if (!empty($row[$key])) {
                    $ids[(int)$row[$key]] = true;
                }
            }
        }
        $texts = empty($ids) ? [] : ClassRegistry::init('AttributeValue')->fetchValues(array_keys($ids));
        foreach ($rows as &$row) {
            if (array_key_exists('target_v1', $row)) {
                $row['target_value1'] = mb_substr((string)($texts[(int)$row['target_v1']] ?? ''), 0, self::TEXT_MAX + 1);
                $row['target_value2'] = mb_substr((string)($texts[(int)$row['target_v2']] ?? ''), 0, self::TEXT_MAX + 1);
                unset($row['target_v1'], $row['target_v2']);
            }
        }
        unset($row);
        return $rows;
    }

    /**
     * @param string[] $uuids
     * @return array uuid => name
     */
    private function orgNames(array $uuids)
    {
        $uuids = array_values(array_unique(array_filter($uuids)));
        if (empty($uuids)) {
            return [];
        }
        return ClassRegistry::init('Organisation')->find('list', [
            'conditions' => ['Organisation.uuid' => $uuids],
            'fields' => ['Organisation.uuid', 'Organisation.name'],
            'recursive' => -1,
        ]);
    }

    /**
     * What the relationships among $rows point to, for the ends the user may
     * see: 'type:uuid' => [type, label, detail].
     */
    private function related(array $user, array $rows)
    {
        $wanted = [];
        foreach ($rows as $row) {
            if ($row['t'] === 'Relationship' && !empty($row['rel_target_uuid'])) {
                $wanted[$row['rel_target_type']][$row['rel_target_uuid']] = true;
            }
        }
        $found = [];
        $acl = $this->acl($user);
        $db = $this->db;
        $a = $db->name('Attribute');
        $o = $db->name('Object');
        $e = $db->name('Event');
        $r = $db->name('EventReport');
        foreach ($wanted as $type => $uuids) {
            foreach (array_chunk(array_keys($uuids), self::IN_CHUNK) as $chunk) {
                $in = implode(', ', array_fill(0, count($chunk), '?'));
                if ($type === 'Attribute') {
                    $rows = $this->rows("SELECT $a.uuid, $a.type, $a.value1_id AS target_v1, $a.value2_id AS target_v2"
                        . " FROM attributes $a JOIN events $e ON $e.id = $a.event_id"
                        . " LEFT JOIN objects $o ON $o.id = $a.object_id"
                        . " WHERE $a.uuid IN ($in) AND $a.deleted = FALSE"
                        . " AND ($a.object_id = 0 OR $o.deleted = FALSE) AND " . $acl['Attribute'], $chunk);
                    foreach ($this->withTargetValues($rows) as $row) {
                        $value = $row['target_value1'] . ($row['target_value2'] !== '' ? '|' . $row['target_value2'] : '');
                        $found["Attribute:{$row['uuid']}"] = ['type' => 'Attribute', 'label' => self::cut($value), 'detail' => $row['type']];
                    }
                } elseif ($type === 'Object') {
                    $rows = $this->rows("SELECT $o.uuid, $o.name FROM objects $o JOIN events $e ON $e.id = $o.event_id"
                        . " WHERE $o.uuid IN ($in) AND $o.deleted = FALSE AND " . $acl['Object'], $chunk);
                    foreach ($rows as $row) {
                        $found["Object:{$row['uuid']}"] = ['type' => 'Object', 'label' => self::cut($row['name']), 'detail' => 'object'];
                    }
                } elseif ($type === 'Event') {
                    $rows = $this->rows("SELECT $e.id, $e.uuid, $e.info FROM events $e"
                        . " WHERE $e.uuid IN ($in) AND " . $acl['Event'], $chunk);
                    foreach ($rows as $row) {
                        $found["Event:{$row['uuid']}"] = ['type' => 'Event', 'label' => self::cut($row['info']), 'detail' => '#' . $row['id']];
                    }
                } elseif ($type === 'EventReport') {
                    $rows = $this->rows("SELECT $r.uuid, $r.name FROM event_reports $r JOIN events $e ON $e.id = $r.event_id"
                        . " WHERE $r.uuid IN ($in) AND $r.deleted = FALSE AND " . $acl['EventReport'], $chunk);
                    foreach ($rows as $row) {
                        $found["EventReport:{$row['uuid']}"] = ['type' => 'EventReport', 'label' => self::cut($row['name']), 'detail' => 'report'];
                    }
                } elseif ($type === 'GalaxyCluster') {
                    $clusters = ClassRegistry::init('GalaxyCluster')->fetchGalaxyClusters($user, [
                        'conditions' => ['GalaxyCluster.uuid' => $chunk],
                        'fields' => ['GalaxyCluster.uuid', 'GalaxyCluster.value', 'GalaxyCluster.type'],
                    ]);
                    foreach ($clusters as $cluster) {
                        $c = $cluster['GalaxyCluster'];
                        $found["GalaxyCluster:{$c['uuid']}"] = ['type' => 'GalaxyCluster', 'label' => self::cut($c['value']), 'detail' => $c['type']];
                    }
                }
            }
        }
        return $found;
    }

    /**
     * The read conditions as SQL: each analyst type's, over a table aliased
     * as the type, and those of the records an entry can hang on.
     */
    private function acl(array $user)
    {
        $key = (int)$user['id'];
        if (!isset($this->acl[$key])) {
            $acl = [];
            foreach (array_keys(self::TYPES) as $type) {
                $Model = ClassRegistry::init($type);
                $acl[$type] = $Model->getDataSource()->conditions($Model->analystDataConditions($user), true, false, $Model);
            }
            $acl['Attribute'] = $this->overview->aclSql($user, 'Attribute');
            $acl['Object'] = $this->overview->aclSql($user, 'Object');
            $EventReport = ClassRegistry::init('EventReport');
            $acl['EventReport'] = $EventReport->getDataSource()->conditions(
                $EventReport->buildACLConditions($user), true, false, $EventReport
            );
            $Event = ClassRegistry::init('Event');
            $acl['Event'] = $Event->getDataSource()->conditions($Event->createEventConditions($user), true, false, $Event);
            $this->acl[$key] = $acl;
        }
        return $this->acl[$key];
    }

    /**
     * A UTC datetime (`Y-m-d H:i:s`) or day as seconds since the epoch.
     */
    public static function seconds($datetime)
    {
        return (new DateTimeImmutable((string)$datetime, new DateTimeZone('UTC')))->getTimestamp();
    }

    private static function day($date)
    {
        return intdiv(self::seconds(substr((string)$date, 0, 10)), 86400);
    }

    private static function cut($text)
    {
        $text = trim(preg_replace('/\s+/u', ' ', (string)$text));
        return mb_strlen($text) > self::TEXT_MAX ? mb_substr($text, 0, self::TEXT_MAX - 1) . '…' : $text;
    }

    private static function escapeLike($value)
    {
        return addcslashes($value, '%_\\');
    }

    private function rows($sql, array $params = [])
    {
        $flat = [];
        foreach ($this->db->fetchAll($sql, $params, ['cache' => false]) as $row) {
            $r = [];
            foreach ($row as $part) {
                if (is_array($part)) {
                    $r += $part;
                }
            }
            $flat[] = $r;
        }
        return $flat;
    }
}
