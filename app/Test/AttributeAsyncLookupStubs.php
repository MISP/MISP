<?php
require_once __DIR__ . '/../Lib/Tools/AttributeAsyncLookupTool.php';

/** phpredis subset, with the tool's Lua scripts reimplemented in PHP. */
class AsyncLookupTestRedis
{
    public $strings = [];
    public $hashes = [];
    public $lists = [];
    public $sets = [];
    public $expiry = [];
    public $commits = 0;
    /** @var callable|null Called before each commit. */
    public $beforeCommit;

    public function set($key, $value, $options = [])
    {
        if (in_array('nx', $options, true) && isset($this->strings[$key])) {
            return false;
        }
        $this->strings[$key] = (string)$value;
        return true;
    }

    public function get($key)
    {
        return $this->strings[$key] ?? false;
    }

    public function del(...$keys)
    {
        foreach ($keys as $key) {
            unset($this->strings[$key], $this->hashes[$key], $this->lists[$key],
                $this->sets[$key]);
        }
        return count($keys);
    }

    public function exists($key)
    {
        return (int)(isset($this->strings[$key]) || isset($this->hashes[$key])
            || isset($this->lists[$key]));
    }

    public function expire($key, $ttl)
    {
        $this->expiry[$key] = ['ttl', $ttl];
        return true;
    }

    public function expireAt($key, $at)
    {
        $this->expiry[$key] = ['at', (int)$at];
        return true;
    }

    public function sMembers($key)
    {
        return array_keys($this->sets[$key] ?? []);
    }

    public function sAdd($key, $member)
    {
        $this->sets[$key][$member] = true;
        return 1;
    }

    public function sRem($key, $member)
    {
        unset($this->sets[$key][$member]);
        return 1;
    }

    public function hMSet($key, array $fields)
    {
        foreach ($fields as $field => $value) {
            $this->hashes[$key][$field] = (string)$value;
        }
        return true;
    }

    public function hSet($key, $field, $value)
    {
        $this->hashes[$key][$field] = (string)$value;
        return 1;
    }

    public function hGetAll($key)
    {
        return $this->hashes[$key] ?? [];
    }

    public function hMGet($key, array $fields)
    {
        $result = [];
        foreach ($fields as $field) {
            $result[$field] = $this->hashes[$key][$field] ?? false;
        }
        return $result;
    }

    public function rPush($key, ...$values)
    {
        foreach ($values as $value) {
            $this->lists[$key][] = (string)$value;
        }
        return count($this->lists[$key]);
    }

    public function lRange($key, $start, $end)
    {
        $list = $this->lists[$key] ?? [];
        return array_slice($list, $start, $end - $start + 1);
    }

    private function hget($key, $field)
    {
        return $this->hashes[$key][$field] ?? null;
    }

    public function eval($script, array $args, $numKeys)
    {
        $keys = array_slice($args, 0, $numKeys);
        $argv = array_slice($args, $numKeys);
        switch ($script) {
            case AttributeAsyncLookupTool::START_SCRIPT:
                if ($this->get($keys[1]) !== $argv[0]) {
                    return -1;
                }
                if (!in_array($this->hget($keys[0], 'status'), ['queued', 'running'], true)) {
                    return 0;
                }
                $this->hashes[$keys[0]]['status'] = 'running';
                $this->hashes[$keys[0]]['updated_at'] = $argv[1];
                $this->hashes[$keys[0]]['started_at'] = $this->hashes[$keys[0]]['started_at'] ?? $argv[1];
                return 1;
            case AttributeAsyncLookupTool::COMMIT_SCRIPT:
                if ($this->beforeCommit) {
                    ($this->beforeCommit)($this);
                }
                if ($this->get($keys[2]) !== $argv[0]) {
                    return -1;
                }
                if ($this->hget($keys[0], 'status') !== 'running') {
                    return -2;
                }
                if ($this->hget($keys[0], 'cursor') !== $argv[1]) {
                    return -3;
                }
                ++$this->commits;
                $lines = array_slice($argv, 14);
                if ($lines) {
                    $this->rPush($keys[1], ...$lines);
                    $this->expireAt($keys[1], $argv[5]);
                }
                if ($argv[6] !== '') {
                    $this->rPush($keys[3], $argv[6]);
                    $this->expireAt($keys[3], $argv[5]);
                }
                foreach (['match', 'no_match', 'invalid', 'duplicate', 'error',
                    'partial_chunks', 'matches'] as $i => $name) {
                    $this->hashes[$keys[0]][$name] = (string)((int)$this->hget($keys[0], $name) + (int)$argv[7 + $i]);
                }
                $this->hashes[$keys[0]]['cursor'] = $argv[2];
                $this->hashes[$keys[0]]['updated_at'] = $argv[3];
                return count($lines);
            case AttributeAsyncLookupTool::FINISH_SCRIPT:
                if ($this->get($keys[1]) !== $argv[0]) {
                    return -1;
                }
                if ($this->hget($keys[0], 'status') !== 'running') {
                    return 0;
                }
                $this->hMSet($keys[0], ['status' => $argv[1], 'finished_at' => $argv[3], 'updated_at' => $argv[3]]);
                if ($argv[2] !== '') {
                    $this->hashes[$keys[0]]['failure'] = $argv[2];
                }
                $this->del($keys[2]);
                return 1;
            case AttributeAsyncLookupTool::CANCEL_SCRIPT:
                $status = $this->hget($keys[0], 'status');
                if ($status === null) {
                    return false;
                }
                $this->del($keys[1], $keys[2], $keys[3]);
                if (in_array($status, ['queued', 'running'], true)) {
                    $this->hMSet($keys[0], ['status' => 'cancelled', 'finished_at' => $argv[0], 'updated_at' => $argv[0]]);
                    return 'cancelled';
                }
                if ($status !== 'cancelled') {
                    $this->hMSet($keys[0], ['expires_at' => $argv[0], 'discarded' => '1']);
                }
                return $status;
            case AttributeAsyncLookupTool::REQUEUE_SCRIPT:
                $status = $this->hget($keys[0], 'status');
                if (!in_array($status, ['queued', 'running'], true) || $this->exists($keys[1])) {
                    return 0;
                }
                if ((float)$argv[0] - (float)$this->hget($keys[0], 'updated_at') < (float)$argv[1]) {
                    return 0;
                }
                $this->hashes[$keys[0]]['updated_at'] = $argv[0];
                $attempts = (int)$this->hget($keys[0], 'attempts') + 1;
                $this->hashes[$keys[0]]['attempts'] = (string)$attempts;
                if ($attempts <= (int)$argv[2]) {
                    return 1;
                }
                if ($status === 'queued') {
                    return 0;
                }
                $this->hMSet($keys[0], ['status' => 'failed', 'failure' => 'worker_unavailable', 'finished_at' => $argv[0]]);
                $this->del($keys[2]);
                return -1;
            case AttributeAsyncLookupTool::RENEW_SCRIPT:
                if ($this->get($keys[1]) !== $argv[0]) {
                    return 0;
                }
                $this->hashes[$keys[0]]['updated_at'] = $argv[2];
                return 1;
            case AttributeAsyncLookupTool::RESERVE_SCRIPT:
                $now = (float)$argv[1];
                for ($i = 0; $i < 3; ++$i) {
                    $live = 0;
                    foreach ($this->sMembers($keys[$i]) as $id) {
                        $job = $argv[7] . '{' . $id . '}:';
                        $status = $this->hget($job . 'meta', 'status');
                        if (!in_array($status, ['queued', 'running'], true)
                            || (float)$this->hget($job . 'meta', 'expires_at') <= $now) {
                            $this->sRem($keys[$i], $id);
                        } elseif (!$this->exists($job . 'lease')
                            && $now - (float)$this->hget($job . 'meta', 'updated_at')
                                >= (float)$argv[$status === 'running' ? 2 : 8]) {
                            $this->hMSet($job . 'meta', ['status' => 'failed', 'failure' => 'worker_unavailable', 'finished_at' => $argv[1]]);
                            $this->del($job . 'in');
                            $this->sRem($keys[$i], $id);
                        } else {
                            ++$live;
                        }
                    }
                    if ($live >= (int)$argv[3 + $i]) {
                        return $i + 1;
                    }
                }
                $fields = array_slice($argv, 9);
                for ($i = 0; $i < count($fields); $i += 2) {
                    $this->hSet($keys[3], $fields[$i], $fields[$i + 1]);
                }
                $this->expireAt($keys[3], $argv[6]);
                for ($i = 0; $i < 3; ++$i) {
                    $this->sAdd($keys[$i], $argv[0]);
                    $this->expireAt($keys[$i], $argv[6]);
                }
                return 0;
            case AttributeAsyncLookupTool::RELEASE_SCRIPT:
                if ($this->get($keys[0]) === $argv[0]) {
                    unset($this->strings[$keys[0]]);
                    return 1;
                }
                return 0;
        }
        throw new LogicException('Unknown script');
    }
}

class AsyncLookupTestStatement
{
    private $rows;

    public function __construct(array $rows)
    {
        $this->rows = $rows;
    }

    public function fetch($mode)
    {
        return array_shift($this->rows) ?? false;
    }

    public function closeCursor()
    {
        return true;
    }
}

/**
 * Evaluates the tool's SQL shapes against in-memory attributes. A query on
 * attributes without the owner's ACL and the deleted filter is an error, so
 * every path is proven to scope its scan before matching.
 */
if (!class_exists('MissingConnectionException')) {
    class MissingConnectionException extends RuntimeException
    {
    }
}

class AsyncLookupTestDatasource
{
    public $config = ['datasource' => 'Database/Mysql'];
    public $queries = [];
    /** @var array[] id => attribute row with 'orgs' (visible to) */
    public $attributes = [];
    /** @var callable|null fn(string $sql, int $n): void, may throw */
    public $hook;
    public $reconnects = 0;
    /** @var bool|null false while a reconnection fails */
    public $connected;

    public function reconnect()
    {
        ++$this->reconnects;
        if ($this->connected === false) {
            throw new MissingConnectionException('Database connection is missing.');
        }
        return true;
    }

    public function name($name)
    {
        return implode('.', array_map(function ($part) {
            return '`' . $part . '`';
        }, explode('.', $name)));
    }

    public function value($value, $type)
    {
        return "'" . str_replace(['\\', "'"], ['\\\\', "\\'"], (string)$value) . "'";
    }

    public function fullTableName($model)
    {
        return '`' . $model->table . '`';
    }

    public function conditions($conditions, $quote, $where, $model)
    {
        return 'ACL[org=' . $conditions['org'] . ';admin=' . (int)$conditions['admin'] . ']';
    }

    private static function literals(string $sql): array
    {
        preg_match_all("/'((?:[^'\\\\]|\\\\.)*)'/s", $sql, $m);
        return array_map(function ($literal) {
            return preg_replace('/\\\\(.)/s', '$1', $literal);
        }, $m[1]);
    }

    private static function equal($left, $right): bool
    {
        return $left !== null && mb_strtolower(rtrim((string)$left, ' '))
            === mb_strtolower(rtrim((string)$right, ' '));
    }

    public function rawQuery($sql)
    {
        if ($this->connected === false) {
            throw new Error('Call to a member function query() on null');
        }
        $this->queries[] = $sql;
        if ($this->hook) {
            ($this->hook)($sql, count($this->queries));
        }
        if (!preg_match('/ACL\[org=(\d+);admin=(\d)\]/', $sql, $acl)
            || strpos($sql, '`Attribute`.`deleted` = 0') === false) {
            throw new LogicException('Unscoped attribute query: ' . $sql);
        }
        $where = substr($sql, strrpos($sql, ' WHERE '));
        preg_match('/`Attribute`.`type` IN \(([^)]*)\)/', $where, $in);
        $types = self::literals($in[1]);
        preg_match('/ LIMIT (\d+)$/', $sql, $limit);
        $limit = isset($limit[1]) ? (int)$limit[1] : PHP_INT_MAX;
        $visible = [];
        ksort($this->attributes);
        foreach ($this->attributes as $id => $row) {
            if (empty($row['deleted']) && in_array($row['type'], $types, true)
                && ($acl[2] === '1' || in_array((int)$acl[1], $row['orgs'], true))) {
                $visible[$id] = $row;
            }
        }
        $rows = [];
        if (preg_match_all("/`Attribute`.`(value[12])` LIKE CONVERT\\('([^']*)'/", $where, $likes, PREG_SET_ORDER)) {
            $column = $likes[0][1];
            foreach ($visible as $row) {
                $value = (string)$row[$column];
                foreach ($likes as [, , $pattern]) {
                    $prefix = rtrim($pattern, '%');
                    $like = $prefix === $pattern ? strcasecmp($value, $pattern) === 0 : stripos($value, $prefix) === 0;
                    if (strpos($value, '/') === false && $like) {
                        $rows[] = self::fields($row);
                        break;
                    }
                }
            }
            usort($rows, function ($a, $b) use ($column) {
                return [strtolower($a[$column]), (int)$a['id']] <=> [strtolower($b[$column]), (int)$b['id']];
            });
        } elseif (preg_match('/`Attribute`.`(value[12])` LIKE \'%\/%\'/', $where, $like)) {
            foreach ($visible as $id => $row) {
                if (strpos((string)$row[$like[1]], '/') !== false) {
                    $rows[] = ['id' => (string)$id, 'cidr' => $row[$like[1]]];
                }
            }
        } elseif (preg_match('/`Attribute`.`id` IN \(([\d,]+)\)/', $where, $ids)) {
            foreach (explode(',', $ids[1]) as $id) {
                if (isset($visible[$id])) {
                    $rows[] = self::fields($visible[$id]);
                }
            }
        } else {
            $start = strpos($sql, 'FROM (') + 6;
            $derived = substr($sql, $start, strrpos($sql, ') `Input`') - $start);
            preg_match_all('/`Attribute`.`(value[12])` = (?:CONVERT\()?`Input`.`v(\d)`/', $sql, $on,
                PREG_SET_ORDER);
            if (!$on) {
                throw new LogicException('Join without a value condition: ' . $sql);
            }
            foreach (explode(' UNION ALL ', $derived) as $select) {
                preg_match('/^SELECT (\d+) AS `fid`/', $select, $fid);
                $values = self::literals($select);
                foreach ($visible as $row) {
                    $match = true;
                    foreach ($on as [, $column, $n]) {
                        $match = $match && self::equal($row[$column], $values[$n]);
                    }
                    if ($match) {
                        $rows[] = ['fid' => $fid[1]] + self::fields($row);
                    }
                }
            }
        }
        return new AsyncLookupTestStatement(array_slice($rows, 0, $limit));
    }

    private static function fields(array $row): array
    {
        return [
            'id' => (string)$row['id'], 'uuid' => $row['uuid'], 'type' => $row['type'],
            'category' => $row['category'], 'to_ids' => $row['to_ids'],
            'event_id' => (string)$row['event_id'], 'value1' => $row['value1'],
            'value2' => $row['value2'], 'event_uuid' => 'event-' . $row['event_id'],
        ];
    }
}

class AsyncLookupTestAttribute
{
    public $db;
    public $table = 'attributes';
    public $Event;
    public $Object;
    public $typeDefinitions = [];
    public $users = [];

    public function __construct()
    {
        $this->db = new AsyncLookupTestDatasource();
        $this->Event = (object)['table' => 'events'];
        $this->Object = (object)['table' => 'objects'];
        foreach (self::types() as $type) {
            $this->typeDefinitions[$type] = [];
        }
    }

    /** Every type MispAttribute defines, read from its source. */
    public static function types(): array
    {
        static $types;
        if ($types === null) {
            $source = file_get_contents(__DIR__ . '/../Model/MispAttribute.php');
            $source = substr($source, strpos($source, 'public function generateTypeDefinitions'));
            $source = substr($source, 0, strpos($source, "    }\n"));
            preg_match_all("/^\s*'([^']+)' => array\('desc'/m", $source, $m);
            $types = $m[1];
        }
        return $types;
    }

    public function getDataSource()
    {
        return $this->db;
    }

    public function schema($column)
    {
        return ['collate' => 'utf8mb4_unicode_ci', 'charset' => 'utf8mb4'];
    }

    public function buildConditions($user)
    {
        $this->users[] = $user;
        return ['org' => (int)$user['org_id'], 'admin' => !empty($user['Role']['perm_site_admin'])];
    }

    public function add(int $id, string $type, string $value1, string $value2 = '', array $extra = [])
    {
        $this->db->attributes[$id] = $extra + [
            'id' => $id, 'uuid' => 'uuid-' . $id, 'type' => $type, 'category' => 'Network activity',
            'to_ids' => '1', 'event_id' => 100 + $id, 'value1' => $value1, 'value2' => $value2,
            'orgs' => [7], 'deleted' => 0,
        ];
    }
}
