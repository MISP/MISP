<?php
require_once __DIR__ . '/AsyncLookupValueTool.php';

/** A missing job and another user's job look the same to the caller. */
class AsyncLookupNotFoundException extends RuntimeException
{
}

/** The submission limits were exceeded; the message is safe to return. */
class AsyncLookupLimitException extends RuntimeException
{
}

/** Too many active jobs for this user. */
class AsyncLookupBusyException extends RuntimeException
{
}

/** A row cap was hit: the chunk is redone one value at a time. */
class AsyncLookupOverflowException extends RuntimeException
{
}

/** Another worker took the job over: stop without committing. */
class AsyncLookupLeaseException extends RuntimeException
{
}

/**
 * Asynchronous bulk IOC lookup.
 *
 * submit() validates the list, folds duplicates and stores one entry per
 * caller position in Redis; run() (a background worker) walks the entries in
 * chunks under a lease, matches every chunk with batched SQL under the
 * owner's current restSearch visibility and commits the chunk's NDJSON lines
 * and counters in one Lua script, so a crashed worker resumes without
 * duplicates. poll() and results() report progress and stream the lines.
 */
class AttributeAsyncLookupTool
{
    const PREFIX = 'misp:async_lookup:';
    const ACTIVE = ['queued', 'running'];
    const TERMINAL = ['done', 'partial', 'failed', 'cancelled'];
    const DEFAULTS = [
        'max_values' => 1000000,
        'max_bytes' => 67108864,
        'max_active_jobs' => 3,
        'max_jobs_per_org' => 10,
        'max_jobs_total' => 20,
        'ttl' => 86400,
        'chunk_size' => 1000,
        'min_prefix_ipv4' => 8,
        'min_prefix_ipv6' => 32,
        'max_cidr_scans' => 1000,
    ];
    const BOUNDS = [
        'max_values' => [1, 10000000],
        'max_bytes' => [1024, 1073741824],
        'max_active_jobs' => [1, 100],
        'max_jobs_per_org' => [1, 1000],
        'max_jobs_total' => [1, 1000],
        'ttl' => [600, 604800],
        'chunk_size' => [100, 5000],
        'min_prefix_ipv4' => [8, 32],
        'min_prefix_ipv6' => [16, 128],
        'max_cidr_scans' => [0, 10000000],
    ];
    /** Job metadata outlives the results so a late poll can say "expired". */
    const GRACE = 86400;
    const LEASE_MS = 120000;
    const STALL_SECONDS = 300;
    /** A started job without a lease or progress for this long is failed. */
    const DEAD_SECONDS = 1200;
    /** A job never taken by a worker for this long is failed. */
    const QUEUED_DEAD_SECONDS = 7200;
    const MAX_ATTEMPTS = 3;
    const MATCHES_PER_VALUE = 100;
    const MAX_JOB_MATCHES = 2000000;
    const MAX_ROWS = 50000;
    const MAX_RANGES = 100000;
    /** Stored addresses, or stored networks, read for one submitted CIDR. */
    const MAX_SCAN_ROWS = 10000;
    const MAX_SCAN_PREFIXES = 256;
    const DENSE = 256;
    const MAX_STATEMENT_BYTES = 4194304;
    const MAX_FAILED_CHUNKS_IN_A_ROW = 3;
    const PROBE_CHUNKS = 10;
    const PROBE_WAIT = 10;
    const PAGE_DEFAULT = 10000;
    const PAGE_MAX = 50000;
    const PAGE_BYTES = 16777216;
    const LISTED_RANGES = 100;
    const COUNTERS = ['match', 'no_match', 'invalid', 'duplicate', 'error'];

    /**
     * KEYS user set, org set, instance set, meta; ARGV job id, now, dead
     * seconds, user cap, org cap, instance cap, sets expire at, key prefix,
     * queued dead seconds, meta field/value pairs. Counts the active jobs of
     * each set, after failing those without a lease or progress for the
     * dead time of their status. Returns the number of the full set, or 0
     * once the slot and metadata are written.
     */
    const RESERVE_SCRIPT = <<<'LUA'
local now = tonumber(ARGV[2])
local function live(set)
    local n = 0
    for _, id in ipairs(redis.call('SMEMBERS', set)) do
        local job = ARGV[8] .. '{' .. id .. '}:'
        local m = redis.call('HMGET', job .. 'meta', 'status', 'expires_at',
            'updated_at')
        if (m[1] ~= 'queued' and m[1] ~= 'running')
            or tonumber(m[2]) <= now then
            redis.call('SREM', set, id)
        elseif redis.call('EXISTS', job .. 'lease') == 0
            and now - tonumber(m[3]) >= tonumber(
                m[1] == 'running' and ARGV[3] or ARGV[9]) then
            redis.call('HSET', job .. 'meta', 'status', 'failed',
                'failure', 'worker_unavailable', 'finished_at', ARGV[2])
            redis.call('DEL', job .. 'in')
            redis.call('SREM', set, id)
        else
            n = n + 1
        end
    end
    return n
end
for i = 1, 3 do
    if live(KEYS[i]) >= tonumber(ARGV[3 + i]) then return i end
end
redis.call('HSET', KEYS[4], unpack(ARGV, 10))
redis.call('EXPIREAT', KEYS[4], ARGV[7])
for i = 1, 3 do
    redis.call('SADD', KEYS[i], ARGV[1])
    redis.call('EXPIREAT', KEYS[i], ARGV[7])
end
return 0
LUA;

    /** KEYS meta, lease; ARGV token, now. */
    const START_SCRIPT = <<<'LUA'
if redis.call('GET', KEYS[2]) ~= ARGV[1] then return -1 end
local s = redis.call('HGET', KEYS[1], 'status')
if s ~= 'queued' and s ~= 'running' then return 0 end
redis.call('HSET', KEYS[1], 'status', 'running', 'updated_at', ARGV[2])
redis.call('HSETNX', KEYS[1], 'started_at', ARGV[2])
return 1
LUA;

    /**
     * KEYS meta, out, lease, fail; ARGV token, cursor, next, now, lease ms,
     * expires at, failed range, match, no_match, invalid, duplicate, error,
     * partial chunk, matches, lines...
     */
    const COMMIT_SCRIPT = <<<'LUA'
if redis.call('GET', KEYS[3]) ~= ARGV[1] then return -1 end
if redis.call('HGET', KEYS[1], 'status') ~= 'running' then return -2 end
if redis.call('HGET', KEYS[1], 'cursor') ~= ARGV[2] then return -3 end
if #ARGV > 14 then
    redis.call('RPUSH', KEYS[2], unpack(ARGV, 15))
    redis.call('EXPIREAT', KEYS[2], ARGV[6])
end
if ARGV[7] ~= '' then
    redis.call('RPUSH', KEYS[4], ARGV[7])
    redis.call('EXPIREAT', KEYS[4], ARGV[6])
end
local names = {'match', 'no_match', 'invalid', 'duplicate', 'error',
    'partial_chunks', 'matches'}
for i, name in ipairs(names) do
    redis.call('HINCRBY', KEYS[1], name, ARGV[7 + i])
end
redis.call('HSET', KEYS[1], 'cursor', ARGV[3], 'updated_at', ARGV[4])
redis.call('PEXPIRE', KEYS[3], ARGV[5])
return #ARGV - 14
LUA;

    /** KEYS meta, lease, in; ARGV token, status, error, now. */
    const FINISH_SCRIPT = <<<'LUA'
if redis.call('GET', KEYS[2]) ~= ARGV[1] then return -1 end
if redis.call('HGET', KEYS[1], 'status') ~= 'running' then return 0 end
redis.call('HSET', KEYS[1], 'status', ARGV[2], 'finished_at', ARGV[4],
    'updated_at', ARGV[4])
if ARGV[3] ~= '' then redis.call('HSET', KEYS[1], 'failure', ARGV[3]) end
redis.call('DEL', KEYS[3])
return 1
LUA;

    /** KEYS meta, in, out, fail; ARGV now. */
    const CANCEL_SCRIPT = <<<'LUA'
local s = redis.call('HGET', KEYS[1], 'status')
if not s then return false end
redis.call('DEL', KEYS[2], KEYS[3], KEYS[4])
if s == 'queued' or s == 'running' then
    redis.call('HSET', KEYS[1], 'status', 'cancelled', 'finished_at', ARGV[1],
        'updated_at', ARGV[1])
    return 'cancelled'
end
if s ~= 'cancelled' then
    redis.call('HSET', KEYS[1], 'expires_at', ARGV[1], 'discarded', '1')
end
return s
LUA;

    /**
     * KEYS meta, lease; ARGV now, stall seconds, max attempts.
     * 1: enqueue a worker again; 0: nothing to do; -1: the job failed.
     */
    const REQUEUE_SCRIPT = <<<'LUA'
local s = redis.call('HGET', KEYS[1], 'status')
if s ~= 'queued' and s ~= 'running' then return 0 end
if redis.call('EXISTS', KEYS[2]) == 1 then return 0 end
local updated = tonumber(redis.call('HGET', KEYS[1], 'updated_at'))
if tonumber(ARGV[1]) - updated < tonumber(ARGV[2]) then return 0 end
redis.call('HSET', KEYS[1], 'updated_at', ARGV[1])
local attempts = redis.call('HINCRBY', KEYS[1], 'attempts', 1)
if attempts <= tonumber(ARGV[3]) then return 1 end
if s == 'queued' then return 0 end
redis.call('HSET', KEYS[1], 'status', 'failed', 'failure', 'worker_unavailable',
    'finished_at', ARGV[1])
redis.call('DEL', KEYS[3])
return -1
LUA;

    /** KEYS lease; ARGV token. */
    const RELEASE_SCRIPT = <<<'LUA'
if redis.call('GET', KEYS[1]) == ARGV[1] then
    return redis.call('DEL', KEYS[1])
end
return 0
LUA;

    /** KEYS meta, lease; ARGV token, lease ms, now. */
    const RENEW_SCRIPT = <<<'LUA'
if redis.call('GET', KEYS[2]) ~= ARGV[1] then return 0 end
redis.call('PEXPIRE', KEYS[2], ARGV[2])
redis.call('HSET', KEYS[1], 'updated_at', ARGV[3])
return 1
LUA;

    private $attribute;
    private $db;
    private $redis;
    private $userLoader;
    private $enqueue;
    private $limits;
    /** @var callable Returns the current time in seconds. */
    public $clock = 'microtime';
    /** @var callable(int): void Waits before a database probe. */
    public $sleep = 'sleep';
    /** @var callable(string, string): void Logs worker-side details. */
    public $logger;
    public $maxRows = self::MAX_ROWS;
    public $maxRanges = self::MAX_RANGES;
    public $maxScanRows = self::MAX_SCAN_ROWS;

    /** Per run */
    private $jobId;
    private $token;
    private $values;
    private $sql;
    private $ranges;
    /** @var array address length => sorted (network . chr(prefix)) records */
    private $sorted;
    /** @var array Scans of the current chunk, by position. */
    private $scanned;
    private $batchPatterns;
    /** @var array Truncated scans kept for the run, by network. */
    private $dense;
    private $reasons;
    private $jobMatches;

    /**
     * @param object $attribute MispAttribute (or compatible).
     * @param object $redis A phpredis connection.
     * @param callable|null $userLoader fn(int $id): ?array, the user as
     *   getAuthUser() returns it, or null when it may no longer search;
     *   run() fails the job without one.
     * @param callable|null $enqueue fn(string $jobId, array $meta): void,
     *   starts a worker for submit() and poll().
     */
    public function __construct($attribute, $redis, ?callable $userLoader,
        ?callable $enqueue = null, ?array $limits = null)
    {
        $this->attribute = $attribute;
        $this->db = $attribute->getDataSource();
        $this->redis = $redis;
        $this->userLoader = $userLoader;
        $this->enqueue = $enqueue;
        $this->limits = $limits === null ? self::limits()
            : $limits + self::DEFAULTS;
        $this->logger = function ($jobId, $message) {
            if (class_exists('CakeLog')) {
                CakeLog::write('error', "Async lookup $jobId: $message");
            }
        };
    }

    /**
     * @param array|null $settings name => value; null reads the MISP settings.
     * @return array The limits, clamped to their bounds.
     */
    public static function limits(?array $settings = null): array
    {
        $limits = [];
        foreach (self::DEFAULTS as $name => $default) {
            $value = $settings === null && class_exists('Configure')
                ? Configure::read('MISP.attribute_async_lookup_' . $name)
                : $settings[$name] ?? null;
            $value = is_numeric($value) ? (int)$value : $default;
            [$min, $max] = self::BOUNDS[$name];
            $limits[$name] = max($min, min($max, $value));
        }
        return $limits;
    }

    /** @return array|null [HTTP status, message] when the API is off. */
    public static function refusal($enabled, $backgroundJobs)
    {
        if (!$enabled) {
            return [403, 'Asynchronous lookups are disabled.'];
        }
        if (!$backgroundJobs) {
            return [503, 'Asynchronous lookups require MISP.background_jobs.'];
        }
        return null;
    }

    /**
     * @param array $values The caller's list, any JSON values.
     * @param string[] $types Attribute types in scope (already validated).
     * @param bool $filtered Whether the caller passed types.
     * @return array Job status, as poll() returns it.
     * @throws AsyncLookupLimitException
     * @throws AsyncLookupBusyException
     */
    public function submit(array $values, array $types, bool $filtered,
        array $user): array
    {
        $userId = (int)($user['id'] ?? 0);
        if ($userId <= 0 || !isset($user['org_id'])) {
            throw new InvalidArgumentException('A user is required.');
        }
        if (count($values) > $this->limits['max_values']) {
            throw new AsyncLookupLimitException(sprintf(
                'A lookup job takes at most %d values.',
                $this->limits['max_values']
            ));
        }
        return $this->store($values, $types, $filtered, $user);
    }

    /**
     * Reserves a slot under the user, organisation and instance caps and
     * writes the job metadata, atomically.
     * @throws AsyncLookupBusyException
     */
    private function reserve(string $jobId, array $meta): void
    {
        $args = [$jobId, sprintf('%.6F', $this->now()),
            (string)self::DEAD_SECONDS,
            (string)$this->limits['max_active_jobs'],
            (string)$this->limits['max_jobs_per_org'],
            (string)$this->limits['max_jobs_total'],
            (string)((int)$meta['expires_at'] + self::GRACE), self::PREFIX,
            (string)self::QUEUED_DEAD_SECONDS];
        foreach ($meta as $field => $value) {
            $args[] = $field;
            $args[] = (string)$value;
        }
        $full = $this->redis->eval(self::RESERVE_SCRIPT, array_merge(
            $this->slotKeys($jobId, $meta), $args), 4);
        if ($full === 1) {
            throw new AsyncLookupBusyException(sprintf(
                'At most %d lookup jobs may be queued or running per user.',
                $this->limits['max_active_jobs']
            ));
        }
        if ($full === 2) {
            throw new AsyncLookupBusyException(sprintf(
                'At most %d lookup jobs may be queued or running per '
                    . 'organisation.',
                $this->limits['max_jobs_per_org']
            ));
        }
        if ($full !== 0) {
            throw new AsyncLookupBusyException(
                'The lookup service is busy. Try again later.'
            );
        }
    }

    private function slotKeys(string $jobId, array $meta): array
    {
        return [self::PREFIX . 'user:' . $meta['owner'],
            self::PREFIX . 'org:' . $meta['org_id'], self::PREFIX . 'active',
            $this->key($jobId, 'meta')];
    }

    private function release(string $jobId, array $meta): void
    {
        $keys = $this->slotKeys($jobId, $meta);
        $this->redis->del($keys[3], $this->key($jobId, 'in'));
        for ($i = 0; $i < 3; ++$i) {
            $this->redis->sRem($keys[$i], $jobId);
        }
    }

    private function store(array $values, array $types, bool $filtered,
        array $user): array
    {
        $jobId = bin2hex(random_bytes(16));
        $inKey = $this->key($jobId, 'in');
        $now = $this->now();
        $expires = (int)ceil($now) + $this->limits['ttl'];
        $meta = [
            'owner' => (string)(int)$user['id'],
            'org_id' => (string)(int)$user['org_id'],
            'site_admin' => empty($user['Role']['perm_site_admin']) ? '0' : '1',
            'read_only' => empty($user['authkey_read_only']) ? '0' : '1',
            'types' => $filtered ? implode(',', $types) : '',
            'status' => 'queued',
            'total' => (string)count($values),
            'cursor' => '0',
            'submitted_at' => sprintf('%.6F', $now),
            'updated_at' => sprintf('%.6F', $now),
            'expires_at' => (string)$expires,
        ];
        foreach (array_merge(self::COUNTERS, ['partial_chunks', 'matches',
            'attempts']) as $counter) {
            $meta[$counter] = '0';
        }
        $this->reserve($jobId, $meta);
        $first = [];
        $batch = [];
        $scans = [];
        try {
            foreach (array_values($values) as $index => $value) {
                if (is_string($value) && isset($first[$value])) {
                    $entry = ['i' => $index, 'd' => $first[$value]];
                } else {
                    $reason = AsyncLookupValueTool::invalidReason($value);
                    if (is_string($value)) {
                        $first[$value] = $index;
                    }
                    $cidr = $reason === null
                        ? AsyncLookupValueTool::cidr(trim($value)) : null;
                    if ($cidr !== null && $cidr[1] < $this->limits[
                        strlen($cidr[0]) === 4 ? 'min_prefix_ipv4'
                            : 'min_prefix_ipv6']) {
                        $reason = 'cidr_too_broad';
                    }
                    if ($reason === null) {
                        $entry = ['i' => $index, 'v' => $value];
                        $network = $cidr === null ? null : implode('/', $cidr);
                        if ($network !== null && !isset($scans[$network])) {
                            if (count($scans)
                                < $this->limits['max_cidr_scans']) {
                                $scans[$network] = true;
                            } else {
                                $entry['n'] = 1;
                            }
                        }
                    } else {
                        $entry = ['i' => $index, 'r' => $reason];
                        if (in_array($reason, ['empty', 'control_characters',
                            'malformed_ip', 'malformed_cidr', 'cidr_too_broad'],
                            true)) {
                            $entry['v'] = $value;
                        }
                    }
                }
                $batch[] = json_encode($entry, JSON_UNESCAPED_SLASHES
                    | JSON_UNESCAPED_UNICODE);
                if (count($batch) === 1000) {
                    $this->redis->rPush($inKey, ...$batch);
                    $this->redis->expireAt($inKey, $expires);
                    $batch = [];
                }
            }
            if ($batch) {
                $this->redis->rPush($inKey, ...$batch);
                $this->redis->expireAt($inKey, $expires);
            }
            unset($first, $batch, $scans);
            if ($this->enqueue !== null) {
                ($this->enqueue)($jobId, $meta);
            }
        } catch (Throwable $e) {
            $this->release($jobId, $meta);
            throw $e;
        }
        return $this->status($jobId, $meta);
    }

    /**
     * Job status. Starts a new worker when the current one died (bounded).
     * @throws AsyncLookupNotFoundException
     */
    public function poll(string $jobId, array $user): array
    {
        $meta = $this->ownedMeta($jobId, $user);
        if (in_array($meta['status'], self::ACTIVE, true)
            && !$this->expired($meta)) {
            $requeue = $this->redis->eval(self::REQUEUE_SCRIPT, [
                $this->key($jobId, 'meta'), $this->key($jobId, 'lease'),
                $this->key($jobId, 'in'), sprintf('%.6F', $this->now()),
                (string)self::STALL_SECONDS, (string)self::MAX_ATTEMPTS,
            ], 3);
            if ($requeue === 1 && $this->enqueue !== null) {
                ($this->enqueue)($jobId, $meta);
            }
            if ($requeue !== 0) {
                $meta = $this->ownedMeta($jobId, $user);
            }
        }
        return $this->status($jobId, $meta);
    }

    /**
     * Result lines from $offset; the end marker follows the last line of a
     * finished job.
     * @return array{lines: string[], next: int, status: string, end: bool}
     * @throws AsyncLookupNotFoundException
     */
    public function results(string $jobId, array $user, int $offset,
        int $limit): array
    {
        if ($offset < 0) {
            throw new InvalidArgumentException('offset must not be negative.');
        }
        $limit = max(1, min(self::PAGE_MAX, $limit));
        $meta = $this->ownedMeta($jobId, $user);
        $status = $this->status($jobId, $meta);
        $lines = [];
        $bytes = 0;
        $exhausted = $status['status'] === 'expired';
        while (!$exhausted && count($lines) < $limit
            && $bytes < self::PAGE_BYTES) {
            $want = min(1000, $limit - count($lines));
            $start = $offset + count($lines);
            $page = $this->redis->lRange($this->key($jobId, 'out'), $start,
                $start + $want - 1);
            $page = is_array($page) ? $page : [];
            foreach ($page as $line) {
                $lines[] = $line;
                $bytes += strlen($line);
            }
            $exhausted = count($page) < $want;
        }
        $next = $offset + count($lines);
        $end = $exhausted && !in_array($status['status'], self::ACTIVE, true);
        if ($end) {
            $lines[] = json_encode(['end' => true] + array_intersect_key(
                $status,
                array_flip(['status', 'total', 'counts', 'partial_reasons',
                    'failed_ranges', 'error'])
            ) + ['lines' => $next], JSON_UNESCAPED_SLASHES);
        }
        return ['lines' => $lines, 'next' => $next,
            'status' => $status['status'], 'end' => $end];
    }

    /**
     * Cancels an active job, or discards a finished job's results. A site
     * administrator may evict any job, learning only its new status.
     * @throws AsyncLookupNotFoundException
     */
    public function cancel(string $jobId, array $user): array
    {
        $evict = !empty($user['Role']['perm_site_admin']);
        try {
            $this->ownedMeta($jobId, $user);
            $evict = false;
        } catch (AsyncLookupNotFoundException $e) {
            if (!$evict || !$this->redis->exists($this->key($jobId, 'meta'))) {
                throw $e;
            }
        }
        $this->redis->eval(self::CANCEL_SCRIPT, [
            $this->key($jobId, 'meta'), $this->key($jobId, 'in'),
            $this->key($jobId, 'out'), $this->key($jobId, 'fail'),
            sprintf('%.6F', $this->now()),
        ], 4);
        $meta = $this->redis->hGetAll($this->key($jobId, 'meta'));
        if ($evict) {
            return ['id' => $jobId, 'status' => $this->expired($meta)
                ? 'expired' : $meta['status']];
        }
        return $this->status($jobId, $this->ownedMeta($jobId, $user));
    }

    private function status(string $jobId, array $meta): array
    {
        $status = $this->expired($meta) ? 'expired' : $meta['status'];
        $total = (int)$meta['total'];
        $processed = min($total, (int)$meta['cursor']);
        $counts = [];
        foreach (array_merge(self::COUNTERS, ['partial_chunks']) as $name) {
            $counts[$name] = (int)($meta[$name] ?? 0);
        }
        $result = [
            'id' => $jobId,
            'status' => $status,
            'total' => $total,
            'processed' => $processed,
            'percent' => $total ? (int)floor(100 * $processed / $total) : 100,
            'counts' => $counts,
            'partial_reasons' => array_values(array_filter(
                ['ip_ranges', 'cidr_contains', 'match_limit'],
                function ($reason) use ($meta) {
                    return !empty($meta['reason_' . $reason]);
                }
            )),
            'failed_ranges' => [],
        ];
        if ($counts['partial_chunks'] > 0 && $status !== 'expired') {
            foreach ((array)$this->redis->lRange($this->key($jobId, 'fail'),
                0, self::LISTED_RANGES - 1) as $range) {
                $result['failed_ranges'][] = array_map('intval',
                    explode('-', $range, 2));
            }
        }
        if (isset($meta['failure'])) {
            $result['error'] = $meta['failure'];
        }
        foreach (['submitted_at', 'started_at', 'finished_at'] as $field) {
            $result[$field] = isset($meta[$field])
                ? (float)$meta[$field] : null;
        }
        $result['expires_at'] = (int)$meta['expires_at'];
        return $result;
    }

    private function expired(array $meta): bool
    {
        return $this->now() >= (float)$meta['expires_at'];
    }

    private function ownedMeta(string $jobId, array $user): array
    {
        if (preg_match('/^[0-9a-f]{32}$/D', $jobId) !== 1) {
            throw new AsyncLookupNotFoundException('Lookup job not found.');
        }
        $meta = $this->redis->hGetAll($this->key($jobId, 'meta'));
        if (!is_array($meta) || !isset($meta['owner'], $meta['status'])
            || !isset($user['id'])
            || (string)(int)$user['id'] !== $meta['owner']) {
            throw new AsyncLookupNotFoundException('Lookup job not found.');
        }
        return $meta;
    }

    private function key(string $jobId, string $part): string
    {
        return self::PREFIX . '{' . $jobId . '}:' . $part;
    }

    private function now(): float
    {
        return (float)($this->clock)(true);
    }

    /**
     * The worker. A rerun resumes after the last committed chunk; a job that
     * is finished, cancelled, expired or held by another worker is left alone.
     * @return string|null The final status, or null when nothing was done.
     * @throws AsyncLookupNotFoundException
     */
    public function run(string $jobId)
    {
        if (preg_match('/^[0-9a-f]{32}$/D', $jobId) !== 1) {
            throw new AsyncLookupNotFoundException('Lookup job not found.');
        }
        $metaKey = $this->key($jobId, 'meta');
        $meta = $this->redis->hGetAll($metaKey);
        if (!is_array($meta) || !isset($meta['status'])) {
            throw new AsyncLookupNotFoundException('Lookup job not found.');
        }
        if (!in_array($meta['status'], self::ACTIVE, true)
            || $this->expired($meta)) {
            return null;
        }
        $leaseKey = $this->key($jobId, 'lease');
        $token = bin2hex(random_bytes(16));
        if (!$this->redis->set($leaseKey, $token, ['nx',
            'px' => self::LEASE_MS])) {
            return null;
        }
        try {
            if ($this->redis->eval(self::START_SCRIPT,
                [$metaKey, $leaseKey, $token, sprintf('%.6F', $this->now())],
                2) !== 1) {
                return null;
            }
            $this->jobId = $jobId;
            $this->token = $token;
            return $this->work($jobId, $meta, $token);
        } catch (AsyncLookupLeaseException $e) {
            return null;
        } finally {
            $this->redis->eval(self::RELEASE_SCRIPT, [$leaseKey, $token], 1);
        }
    }

    private function work(string $jobId, array $meta, string $token)
    {
        $user = $this->userLoader === null ? null
            : ($this->userLoader)((int)$meta['owner']);
        if (!is_array($user) || (string)(int)($user['id'] ?? 0)
            !== $meta['owner']) {
            return $this->finish($jobId, $token, 'failed', 'user_unavailable');
        }
        if (($meta['read_only'] ?? '0') === '1') {
            $user = self::readOnly($user);
        }
        $known = array_keys($this->attribute->typeDefinitions);
        $types = AsyncLookupValueTool::scopeTypes($known, $meta['types'] === ''
            ? null : explode(',', $meta['types']));
        $this->sql = $this->sqlContext($user, $types);
        $this->values = new AsyncLookupValueTool($types, !array_filter(
            $this->sql['collations'],
            function ($collation) {
                return $collation === null
                    || substr($collation, -3) !== '_ci';
            }
        ));
        $this->ranges = null;
        $this->sorted = [];
        $this->batchPatterns = self::MAX_SCAN_PREFIXES;
        $this->dense = [];
        $this->reasons = [];
        $this->jobMatches = (int)$meta['matches'];
        $total = (int)$meta['total'];
        $cursor = (int)$meta['cursor'];
        $failedInARow = 0;
        $keys = [$this->key($jobId, 'meta'), $this->key($jobId, 'out'),
            $this->key($jobId, 'lease'), $this->key($jobId, 'fail')];
        while ($cursor < $total) {
            if ($this->now() >= (float)$meta['expires_at']) {
                return null;
            }
            $raw = $this->redis->lRange($this->key($jobId, 'in'), $cursor,
                $cursor + $this->limits['chunk_size'] - 1);
            if (!is_array($raw) || !$raw) {
                return $this->finish($jobId, $token, 'failed', 'input_expired');
            }
            $entries = array_map(function ($line) {
                return json_decode($line, true);
            }, $raw);
            $probe = $failedInARow >= self::MAX_FAILED_CHUNKS_IN_A_ROW;
            $skip = $probe && $failedInARow % self::PROBE_CHUNKS !== 0;
            if ($probe && !$skip) {
                $skip = !$this->reconnect();
            }
            $chunk = $this->chunk($jobId, $entries, $skip, $probe);
            $failedInARow = $chunk['failed'] ? $failedInARow + 1 : 0;
            $next = $cursor + count($entries);
            foreach ($this->reasons as $reason => $unused) {
                $this->redis->hSet($keys[0], 'reason_' . $reason, '1');
            }
            $args = [$token, (string)$cursor, (string)$next,
                sprintf('%.6F', $this->now()), (string)self::LEASE_MS,
                (string)$meta['expires_at'],
                $chunk['errors'] ? $cursor . '-' . $next : ''];
            foreach (self::COUNTERS as $name) {
                $args[] = (string)$chunk['counts'][$name];
            }
            $args[] = $chunk['errors'] ? '1' : '0';
            $args[] = (string)$chunk['matches'];
            $result = $this->redis->eval(self::COMMIT_SCRIPT,
                array_merge($keys, $args, $chunk['lines']), 4);
            if (!is_int($result) || $result < 0) {
                return null;
            }
            $cursor = $next;
        }
        $meta = $this->redis->hGetAll($keys[0]);
        $looked = (int)$meta['match'] + (int)$meta['no_match'];
        if ((int)$meta['error'] > 0 && $looked === 0) {
            return $this->finish($jobId, $token, 'failed',
                'database_unavailable');
        }
        $partial = (int)$meta['error'] > 0 || !empty($meta['reason_ip_ranges'])
            || !empty($meta['reason_cidr_contains'])
            || !empty($meta['reason_match_limit']);
        return $this->finish($jobId, $token, $partial ? 'partial' : 'done', '');
    }

    /** The role a read-only auth key leaves its user, as AuthKey does. */
    private static function readOnly(array $user): array
    {
        foreach ($user['Role'] ?? [] as $key => $value) {
            if (strpos($key, 'perm_') === 0 && $key !== 'perm_auth'
                && $key !== 'perm_audit') {
                $user['Role'][$key] = 0;
            }
        }
        $user['authkey_read_only'] = true;
        return $user;
    }

    /** Waits for the database to come back and opens a new connection. */
    private function reconnect(): bool
    {
        $this->renew();
        ($this->sleep)(self::PROBE_WAIT);
        $this->renew();
        try {
            return $this->db->reconnect() !== false;
        } catch (Exception $e) {
            ($this->logger)($this->jobId, get_class($e) . ': '
                . $e->getMessage());
            return false;
        }
    }

    /** Extends the lease during long work, or stops a worker that lost it. */
    private function renew(): void
    {
        if ($this->redis->eval(self::RENEW_SCRIPT, [
            $this->key($this->jobId, 'meta'), $this->key($this->jobId, 'lease'),
            $this->token, (string)self::LEASE_MS, sprintf('%.6F', $this->now()),
        ], 2) !== 1) {
            throw new AsyncLookupLeaseException('Lookup job lease lost.');
        }
    }

    private function finish(string $jobId, string $token, string $status,
        string $error)
    {
        $done = $this->redis->eval(self::FINISH_SCRIPT, [
            $this->key($jobId, 'meta'), $this->key($jobId, 'lease'),
            $this->key($jobId, 'in'), $token, $status, $error,
            sprintf('%.6F', $this->now()),
        ], 3);
        return $done === 1 ? $status : null;
    }

    /**
     * Lines and counters of one chunk. A database error retries the chunk
     * once, one value at a time; values that still fail get "error" lines.
     * After repeated failures chunks are skipped, except for a periodic
     * $probe that is tried as one batch only.
     */
    private function chunk(string $jobId, array $entries, bool $aborted,
        bool $probe): array
    {
        $counts = array_fill_keys(self::COUNTERS, 0);
        $inputs = [];
        foreach ($entries as $position => $entry) {
            if (isset($entry['v']) && !isset($entry['r'])) {
                $inputs[$position] = $this->values->forms($entry['v'])
                    + ['scan' => empty($entry['n'])];
            }
        }
        $this->scanned = [];
        $found = [];
        $failed = [];
        if ($aborted) {
            $failed = array_fill_keys(array_keys($inputs), 'aborted');
        } elseif ($inputs) {
            try {
                $found = $this->lookup($inputs, false);
            } catch (AsyncLookupLeaseException $e) {
                throw $e;
            } catch (Exception $e) {
                if (!$e instanceof AsyncLookupOverflowException) {
                    ($this->logger)($jobId, get_class($e) . ': '
                        . $e->getMessage());
                }
                $this->renew();
                $retry = $inputs;
                if ($probe && !$e instanceof AsyncLookupOverflowException) {
                    $retry = [];
                    $failed = array_fill_keys(array_keys($inputs), 'aborted');
                }
                foreach ($retry as $position => $forms) {
                    if ($position % 50 === 49) {
                        $this->renew();
                    }
                    try {
                        $found += $this->lookup([$position => $forms], true);
                    } catch (AsyncLookupLeaseException $e) {
                        throw $e;
                    } catch (Exception $e) {
                        ($this->logger)($jobId, get_class($e) . ': '
                            . $e->getMessage());
                        $failed[$position] = 'lookup_failed';
                    }
                }
            }
        }
        $lines = [];
        $matches = 0;
        foreach ($entries as $position => $entry) {
            $line = ['index' => (int)$entry['i']];
            if (isset($entry['d'])) {
                $line += ['status' => 'duplicate', 'of' => (int)$entry['d']];
            } elseif (isset($entry['r'])) {
                if (array_key_exists('v', $entry)) {
                    $line['value'] = $entry['v'];
                }
                $line += ['status' => 'invalid', 'reason' => $entry['r']];
            } else {
                $line['value'] = $entry['v'];
                if (isset($failed[$position])) {
                    $line += ['status' => 'error',
                        'reason' => $failed[$position]];
                } else {
                    $line += $this->matchLine($found[$position] ?? null,
                        $inputs[$position], $matches);
                }
            }
            ++$counts[$line['status']];
            $lines[] = json_encode($line, JSON_UNESCAPED_SLASHES
                | JSON_UNESCAPED_UNICODE);
        }
        return [
            'lines' => $lines,
            'counts' => $counts,
            'matches' => $matches,
            'errors' => (bool)$failed,
            'failed' => $inputs && count($failed) === count($inputs),
        ];
    }

    private function matchLine($found, array $forms, int &$matches): array
    {
        $line = [];
        $network = $forms['ip'] !== null || $forms['cidr'] !== null;
        if ($network && $this->ranges === false) {
            $line['incomplete'][] = 'ip_ranges';
        }
        if ($forms['cidr'] !== null && !$forms['scan']) {
            $line['incomplete'][] = 'cidr_contains';
            $this->reasons['cidr_contains'] = true;
        }
        if (empty($found['rows'])) {
            return ['status' => 'no_match'] + $line
                + (empty($found['truncated']) ? [] : ['truncated' => true]);
        }
        $rows = $found['rows'];
        ksort($rows);
        $truncated = !empty($found['truncated'])
            || count($rows) > self::MATCHES_PER_VALUE;
        $rows = array_slice($rows, 0, self::MATCHES_PER_VALUE, true);
        if ($this->jobMatches + count($rows) > self::MAX_JOB_MATCHES) {
            $this->reasons['match_limit'] = true;
            return ['status' => 'match', 'matches' => [], 'truncated' => true]
                + $line;
        }
        $this->jobMatches += count($rows);
        $matches += count($rows);
        $line = ['status' => 'match', 'matches' => array_values($rows)] + $line;
        $groups = ['ip_range' => 'ip_ranges', 'cidr_overlap' => 'ip_ranges',
            'cidr_contains' => 'addresses', 'domain' => 'domains'];
        $stored = [];
        foreach ($rows as $row) {
            if (isset($groups[$row['via']])) {
                $stored[$groups[$row['via']]][$row['stored']] = true;
            }
        }
        foreach (array_unique($groups) as $group) {
            if (isset($stored[$group])) {
                $line[$group] = array_keys($stored[$group]);
            }
        }
        if ($truncated) {
            $line['truncated'] = true;
        }
        return $line;
    }

    /** SQL fragments shared by every query of a run. */
    private function sqlContext(array $user, array $types): array
    {
        $db = $this->db;
        $acl = $db->conditions(
            $this->attribute->buildConditions($user),
            true,
            false,
            $this->attribute
        );
        $from = ' INNER JOIN ' . $db->fullTableName($this->attribute->Event)
            . ' ' . $db->name('Event') . ' ON ' . $db->name('Event.id') . ' = '
            . $db->name('Attribute.event_id')
            . ' LEFT JOIN ' . $db->fullTableName($this->attribute->Object)
            . ' ' . $db->name('Object') . ' ON ' . $db->name('Object.id')
            . ' = ' . $db->name('Attribute.object_id');
        $where = $db->name('Attribute.deleted') . ' = 0'
            . ' AND (' . ($acl ?: '1=1') . ')';
        $fields = [];
        foreach (['id', 'uuid', 'type', 'category', 'to_ids', 'event_id',
            'value1', 'value2'] as $field) {
            $fields[] = $db->name('Attribute.' . $field) . ' AS '
                . $db->name($field);
        }
        $fields[] = $db->name('Event.uuid') . ' AS ' . $db->name('event_uuid');
        $collations = [];
        $mysql = preg_match('/mysql|maria/i',
            $db->config['datasource'] ?? get_class($db)) === 1;
        foreach (['value1', 'value2'] as $column) {
            $schema = $this->attribute->schema($column);
            $collations[$column] = $mysql && !empty($schema['collate'])
                ? strtolower($schema['collate']) : null;
        }
        return [
            'table' => $db->fullTableName($this->attribute) . ' '
                . $db->name('Attribute'),
            'from' => $from,
            'where' => $where,
            'fields' => implode(', ', $fields),
            'types' => $types,
            'collations' => $collations,
            'hint' => $mysql,
            'admin' => !empty($user['Role']['perm_site_admin']),
        ];
    }

    private function typeList(array $types): string
    {
        return $this->db->name('Attribute.type') . ' IN (' . implode(',',
            array_map(function ($type) {
                return $this->db->value($type, 'string');
            }, $types)) . ')';
    }

    private function literal(string $value, string $column): string
    {
        return $this->collated($this->db->value($value, 'string'), $column);
    }

    /** An expression in the column's character set and collation. */
    private function collated(string $expression, string $column): string
    {
        $collation = $this->sql['collations'][$column];
        if ($collation === null) {
            return $expression;
        }
        return 'CONVERT(' . $expression . ' USING '
            . explode('_', $collation, 2)[0] . ') COLLATE ' . $collation;
    }

    /**
     * Matches of the given inputs, keyed by input position.
     * @param bool $single One input: rows are capped, never an overflow.
     * @return array position => ['rows' => [attribute id => match],
     *   'truncated' => bool]
     */
    private function lookup(array $inputs, bool $single): array
    {
        $found = [];
        $this->contained($found, $inputs);
        $rowLimit = $single ? self::MATCHES_PER_VALUE + 1 : $this->maxRows + 1;
        $value2Types = $this->values->value2Types();
        $columns = ['value1' => $this->sql['types'], 'value2' => $value2Types];
        foreach ($columns as $column => $types) {
            if (!$types) {
                continue;
            }
            $forms = [];
            foreach ($inputs as $position => $input) {
                foreach ($input['single'] as $form => $families) {
                    $forms[] = [$position, [$form], $families];
                }
            }
            $this->query($found, $forms, [$column], $types, $rowLimit,
                $single, 'exact', function ($row, $families) use ($column) {
                    return $this->values->accepts($families, $row['type'],
                        $column);
                });
        }
        $composites = [];
        foreach ($inputs as $position => $input) {
            foreach ($input['composite'] as [$first, $second, $types]) {
                $composites[] = [$position, [$first, $second], $types];
            }
        }
        if ($composites) {
            $this->query($found, $composites, ['value1', 'value2'],
                $this->values->compositeTypes(), $rowLimit, $single, 'exact',
                function ($row, $types) {
                    return isset($types[$row['type']]);
                });
        }
        $parents = [];
        foreach ($inputs as $position => $input) {
            foreach ($input['parents'] as $parent) {
                $parents[] = [$position, [$parent], $parent];
            }
        }
        if ($parents && $this->values->domainTypes()) {
            $this->query($found, $parents, ['value1'],
                $this->values->domainTypes(), $rowLimit, $single, 'domain',
                function ($row, $parent) {
                    return true;
                });
        }
        $this->ranges($found, $inputs, $single);
        return $found;
    }

    /**
     * One derived-table join per statement-sized batch of forms.
     * @param array $forms list of [position, [column values], context]
     */
    private function query(array &$found, array $forms, array $columns,
        array $types, int $rowLimit, bool $single, string $via,
        callable $accept): void
    {
        $db = $this->db;
        $batch = [];
        $bytes = 0;
        $flush = function () use (&$batch, &$bytes, &$found, $columns, $types,
            $rowLimit, $single, $via, $accept, $db) {
            if (!$batch) {
                return;
            }
            $selects = [];
            foreach ($batch as $id => [, $values]) {
                $parts = [$id . ' AS ' . $db->name('fid')];
                foreach ($columns as $n => $column) {
                    $parts[] = $db->value($values[$n], 'string') . ' AS '
                        . $db->name('v' . $n);
                }
                $selects[] = 'SELECT ' . implode(', ', $parts);
            }
            $on = [];
            foreach ($columns as $n => $column) {
                $on[] = $db->name('Attribute.' . $column) . ' = '
                    . $this->collated($db->name('Input.v' . $n), $column);
            }
            $sql = 'SELECT ' . $db->name('Input.fid') . ' AS '
                . $db->name('fid') . ', ' . $this->sql['fields']
                . ' FROM (' . implode(' UNION ALL ', $selects) . ') '
                . $db->name('Input') . ' INNER JOIN ' . $this->sql['table']
                . ' ON ' . implode(' AND ', $on) . $this->sql['from']
                . ' WHERE ' . $this->typeList($types) . ' AND '
                . $this->sql['where']
                . ($single ? ' ORDER BY ' . $db->name('Attribute.id') : '')
                . ' LIMIT ' . $rowLimit;
            $count = 0;
            foreach ($this->rows($sql) as $row) {
                if (++$count >= $rowLimit) {
                    if (!$single) {
                        throw new AsyncLookupOverflowException(
                            'Too many rows.'
                        );
                    }
                }
                [$position, , $context] = $batch[(int)$row['fid']];
                if ($count >= $rowLimit) {
                    $found[$position]['truncated'] = true;
                    break;
                }
                if ($accept($row, $context)) {
                    $this->addMatch($found, $position, $row, $via,
                        $via === 'domain' ? $context : null);
                }
            }
            $batch = [];
            $bytes = 0;
        };
        foreach ($forms as $form) {
            $size = 0;
            foreach ($form[1] as $value) {
                $size += strlen($value) + 64;
            }
            if ($bytes + $size > self::MAX_STATEMENT_BYTES) {
                $flush();
            }
            $batch[] = $form;
            $bytes += $size;
        }
        $flush();
    }

    private function addMatch(array &$found, int $position, array $row,
        string $via, ?string $stored): void
    {
        $id = (int)$row['id'];
        if (!isset($found[$position]['rows'][$id])) {
            $found[$position]['rows'][$id] = self::match($row, $via, $stored);
        }
    }

    private static function match(array $row, string $via, ?string $stored)
    {
        $match = [
            'via' => $via,
            'attribute_uuid' => $row['uuid'],
            'type' => $row['type'],
            'category' => $row['category'],
            'to_ids' => (bool)$row['to_ids'],
            'event_id' => (string)$row['event_id'],
            'event_uuid' => $row['event_uuid'],
        ];
        if ($stored !== null) {
            $match['stored'] = $stored;
        }
        return $match;
    }

    /** Adds to a set of the lowest attribute IDs, kept small. */
    private static function keep(array &$set, int $id, $item): void
    {
        $set[$id] = $item;
        if (count($set) > 2 * self::MATCHES_PER_VALUE) {
            ksort($set);
            $set = array_slice($set, 0, self::MATCHES_PER_VALUE + 1, true);
        }
    }

    private static function lowest(array $set): array
    {
        ksort($set);
        return array_slice($set, 0, self::MATCHES_PER_VALUE + 1, true);
    }

    /**
     * IP and CIDR inputs against the owner's visible CIDR attributes. They
     * are loaded once per run, under the owner's ACL, and indexed by masked
     * network; the lowest candidate IDs are re-read under the ACL so later
     * edits are honoured.
     */
    private function ranges(array &$found, array $inputs, bool $single): void
    {
        $candidates = [];
        $enumerated = 0;
        foreach ($inputs as $position => $input) {
            if ($input['ip'] === null && $input['cidr'] === null) {
                continue;
            }
            if ($this->ranges === null) {
                $this->ranges = $this->loadRanges();
                $this->renew();
            }
            if ($this->ranges === false) {
                $this->reasons['ip_ranges'] = true;
                return;
            }
            [$address, $length] = $input['cidr']
                ?? [$input['ip'], 8 * strlen($input['ip'])];
            $ids = [];
            foreach ($this->ranges[strlen($address)] ?? [] as $prefix
                => $networks) {
                if ($prefix > $length) {
                    break;
                }
                $network = AsyncLookupValueTool::masked($address, $prefix);
                foreach (array_slice($networks[$network] ?? [], 0,
                    self::MATCHES_PER_VALUE + 1) as $id) {
                    self::keep($ids, $id, true);
                }
            }
            if ($input['cidr'] !== null && $input['scan']) {
                if (++$enumerated % 100 === 0) {
                    $this->renew();
                }
                if (!$this->inside($ids, $address, $length)) {
                    $found[$position]['truncated'] = true;
                }
            }
            $ids = self::lowest($ids);
            if (count($ids) > self::MATCHES_PER_VALUE) {
                $found[$position]['truncated'] = true;
                array_pop($ids);
            }
            foreach ($ids as $id => $unused) {
                $candidates[$id][] = $position;
            }
        }
        if (!$candidates) {
            return;
        }
        ksort($candidates);
        $db = $this->db;
        foreach (array_chunk(array_keys($candidates), 1000) as $ids) {
            $sql = 'SELECT ' . $this->sql['fields'] . ' FROM '
                . $this->sql['table'] . $this->sql['from'] . ' WHERE '
                . $db->name('Attribute.id') . ' IN (' . implode(',', $ids)
                . ') AND ' . $this->typeList(array_keys(
                    AsyncLookupValueTool::IP_COLUMNS
                )) . ' AND ' . $this->sql['where'];
            foreach ($this->rows($sql) as $row) {
                $column = AsyncLookupValueTool::IP_COLUMNS[$row['type']];
                $stored = (string)$row[$column];
                $network = AsyncLookupValueTool::network($stored);
                foreach ($candidates[(int)$row['id']] ?? [] as $position) {
                    $input = $inputs[$position];
                    [$address, $length] = $input['cidr']
                        ?? [$input['ip'], 8 * strlen($input['ip'])];
                    if ($network === null
                        || strlen($address) !== strlen($network[0])) {
                        continue;
                    }
                    $bits = min($length, $network[1]);
                    if (AsyncLookupValueTool::masked($address, $bits)
                        === AsyncLookupValueTool::masked($network[0], $bits)) {
                        $this->addMatch($found, $position, $row,
                            $input['cidr'] === null ? 'ip_range'
                                : 'cidr_overlap', $stored);
                    }
                }
            }
        }
    }

    /**
     * Adds the stored networks lying inside a submitted one, lowest IDs
     * first. False when more than maxScanRows networks had to be read.
     */
    private function inside(array &$ids, string $network, int $prefix): bool
    {
        $length = strlen($network);
        if (!isset($this->sorted[$length])) {
            $records = [];
            foreach ($this->ranges[$length] ?? [] as $bits => $networks) {
                foreach ($networks as $start => $unused) {
                    $records[] = $start . chr($bits);
                }
            }
            sort($records, SORT_STRING);
            $this->sorted[$length] = implode('', $records);
        }
        $records = $this->sorted[$length];
        $size = $length + 1;
        $low = 0;
        $high = intdiv(strlen($records), $size);
        while ($low < $high) {
            $middle = ($low + $high) >> 1;
            if (strcmp(substr($records, $middle * $size, $length), $network)
                < 0) {
                $low = $middle + 1;
            } else {
                $high = $middle;
            }
        }
        $last = AsyncLookupValueTool::last($network, $prefix);
        for ($read = 0; $low * $size < strlen($records); ++$low) {
            $start = substr($records, $low * $size, $length);
            if (strcmp($start, $last) > 0) {
                break;
            }
            if (++$read > $this->maxScanRows) {
                return false;
            }
            $bits = ord($records[$low * $size + $length]);
            foreach (array_slice($this->ranges[$length][$bits][$start], 0,
                self::MATCHES_PER_VALUE + 1) as $id) {
                self::keep($ids, $id, true);
            }
        }
        return true;
    }

    /**
     * Stored addresses inside the submitted networks, read under the ACL
     * through text-prefix ranges of the value indexes and checked
     * numerically. Networks share one statement per batch; when it reads
     * more than maxScanRows rows each network is read alone, up to that many
     * rows, so the result never depends on the batch. Batches shrink after
     * such a fallback and grow back after a batch that fits.
     */
    private function contained(array &$found, array $inputs): void
    {
        $batch = [];
        $size = 0;
        $flush = function () use (&$batch, &$size) {
            if (!$batch) {
                return;
            }
            $sets = $this->scan($batch, $this->maxScanRows);
            if ($sets === null) {
                $this->batchPatterns = max(1, $this->batchPatterns >> 2);
                $networks = [];
                foreach ($batch as $position => [$network, $prefix]) {
                    $networks[$network . chr($prefix)][$position]
                        = [$network, $prefix];
                }
                $sets = [];
                foreach ($networks as $targets) {
                    $sets += $this->scan($targets, $this->maxScanRows);
                }
            } elseif (!array_filter(array_column($sets, 'truncated'))) {
                $this->batchPatterns = min(self::MAX_SCAN_PREFIXES,
                    2 * $this->batchPatterns);
            }
            foreach ($sets as $position => $set) {
                $key = implode(chr(0), $batch[$position]);
                if ($set['truncated'] && count($this->dense) < self::DENSE) {
                    $this->dense[$key] = $set;
                }
            }
            $this->scanned += $sets;
            $batch = [];
            $size = 0;
        };
        foreach ($inputs as $position => $input) {
            if ($input['cidr'] === null || !$input['scan']
                || isset($this->scanned[$position])) {
                continue;
            }
            $key = implode(chr(0), $input['cidr']);
            if (isset($this->dense[$key])) {
                $this->scanned[$position] = $this->dense[$key];
                continue;
            }
            $count = count(AsyncLookupValueTool::likePrefixes(
                ...$input['cidr']));
            if ($batch && $size + $count > $this->batchPatterns) {
                $flush();
            }
            $batch[$position] = $input['cidr'];
            $size += $count;
        }
        $flush();
        foreach ($inputs as $position => $input) {
            foreach ($this->scanned[$position]['rows'] ?? [] as $id => $match) {
                if (!isset($found[$position]['rows'][$id])) {
                    $found[$position]['rows'][$id] = $match;
                }
            }
            if (!empty($this->scanned[$position]['truncated'])) {
                $found[$position]['truncated'] = true;
            }
        }
    }

    /**
     * @param array $targets position => [packed network, prefix]
     * @return array|null position => ['rows' => [id => match],
     *   'truncated' => bool]; null when more than one network was read and
     *   that took more than $limit rows.
     */
    private function scan(array $targets, int $limit)
    {
        $index = [];
        $texts = [];
        $distinct = [];
        foreach ($targets as [$network, $prefix]) {
            $index[strlen($network)][$prefix][$network] = $network
                . chr($prefix);
            $distinct[$network . chr($prefix)] = true;
            foreach (AsyncLookupValueTool::likePrefixes($network, $prefix)
                as $text) {
                $texts[$text] = true;
            }
        }
        $texts = array_map('strval', array_keys($texts));
        sort($texts, SORT_STRING);
        $covering = [];
        foreach ($texts as $text) {
            $wider = $covering ? end($covering) : '';
            if (substr($wider, -1) !== '%'
                || strpos($text, substr($wider, 0, -1)) !== 0) {
                $covering[] = $text;
            }
        }
        $found = [];
        $truncated = false;
        $db = $this->db;
        foreach ($this->values->ipColumns() as $column => $types) {
            $name = $db->name('Attribute.' . $column);
            $like = [];
            foreach ($covering as $text) {
                $like[] = $name . ' LIKE ' . $this->literal($text, $column);
            }
            $sql = function ($hint) use ($db, $column, $name, $like, $types,
                $limit) {
                return 'SELECT ' . $this->sql['fields'] . ' FROM '
                    . $this->sql['table'] . ($hint ? ' FORCE INDEX ('
                        . $db->name($column) . ')' : '')
                    . $this->sql['from'] . ' WHERE ('
                    . implode(' OR ', $like) . ') AND ' . $name
                    . " NOT LIKE '%/%' AND " . $this->typeList($types)
                    . ' AND ' . $this->sql['where'] . ' LIMIT ' . ($limit + 1);
            };
            try {
                $rows = $this->rows($sql($this->sql['hint']));
            } catch (Exception $e) {
                if (!$this->sql['hint']) {
                    throw $e;
                }
                ($this->logger)($this->jobId, 'Index hint dropped: '
                    . $e->getMessage());
                $this->sql['hint'] = false;
                $rows = $this->rows($sql(false));
            }
            $read = 0;
            foreach ($rows as $row) {
                if (++$read > $limit) {
                    if (count($distinct) > 1) {
                        return null;
                    }
                    $truncated = true;
                    break;
                }
                $stored = (string)$row[$column];
                if (!filter_var($stored, FILTER_VALIDATE_IP)) {
                    continue;
                }
                $address = inet_pton($stored);
                foreach ($index[strlen($address)] ?? [] as $prefix
                    => $networks) {
                    $key = $networks[AsyncLookupValueTool::masked($address,
                        $prefix)] ?? null;
                    if ($key !== null) {
                        $found[$key] = $found[$key] ?? [];
                        self::keep($found[$key], (int)$row['id'],
                            ['stored' => $stored] + $row);
                    }
                }
            }
            $this->renew();
        }
        foreach ($found as &$rows) {
            $rows = array_map(function ($row) {
                return self::match($row, 'cidr_contains', $row['stored']);
            }, self::lowest($rows));
        }
        unset($rows);
        $sets = [];
        foreach ($targets as $position => [$network, $prefix]) {
            $sets[$position] = ['rows' => $found[$network . chr($prefix)]
                ?? [], 'truncated' => $truncated];
        }
        return $sets;
    }

    /**
     * A site administrator's networks are read through the type index: the
     * planner would otherwise read every attribute of every event.
     * @return array|false [address length][prefix][network] => ids
     */
    private function loadRanges()
    {
        $ranges = [];
        $count = 0;
        try {
            foreach ($this->values->ipColumns() as $column => $types) {
                $sql = function ($hint) use ($column, $types, $count) {
                    return 'SELECT ' . $this->db->name('Attribute.id') . ' AS '
                        . $this->db->name('id') . ', '
                        . $this->db->name('Attribute.' . $column) . ' AS '
                        . $this->db->name('cidr') . ' FROM '
                        . $this->sql['table'] . ($hint ? ' FORCE INDEX ('
                            . $this->db->name('type') . ')' : '')
                        . $this->sql['from'] . ' WHERE '
                        . $this->typeList($types) . ' AND '
                        . $this->db->name('Attribute.' . $column)
                        . " LIKE '%/%' AND " . $this->sql['where']
                        . ' LIMIT ' . ($this->maxRanges - $count + 1);
                };
                $hint = $this->sql['hint'] && $this->sql['admin'];
                try {
                    $rows = $this->rows($sql($hint));
                } catch (Exception $e) {
                    if (!$hint) {
                        throw $e;
                    }
                    ($this->logger)($this->jobId, 'Index hint dropped: '
                        . $e->getMessage());
                    $this->sql['hint'] = false;
                    $rows = $this->rows($sql(false));
                }
                foreach ($rows as $row) {
                    if (++$count > $this->maxRanges) {
                        return false;
                    }
                    $network = AsyncLookupValueTool::network(
                        (string)$row['cidr']
                    );
                    if ($network !== null) {
                        $ranges[strlen($network[0])][$network[1]]
                            [$network[0]][] = (int)$row['id'];
                    }
                }
            }
        } catch (Exception $e) {
            return false;
        }
        foreach ($ranges as &$prefixes) {
            ksort($prefixes);
            foreach ($prefixes as &$networks) {
                foreach ($networks as &$ids) {
                    sort($ids);
                }
            }
        }
        unset($prefixes, $networks, $ids);
        return $ranges;
    }

    /** Runs the statement now; its rows are read as the result is walked. */
    private function rows(string $sql): Generator
    {
        $statement = $this->db->rawQuery($sql);
        if (!is_object($statement)) {
            throw new RuntimeException('The lookup query failed.');
        }
        return self::fetch($statement);
    }

    private static function fetch($statement): Generator
    {
        try {
            while (($row = $statement->fetch(PDO::FETCH_ASSOC)) !== false) {
                yield $row;
            }
        } finally {
            $statement->closeCursor();
        }
    }
}
