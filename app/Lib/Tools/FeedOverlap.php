<?php

class FeedOverlap
{
    public static function sourceKey(array $source): string
    {
        if (isset($source['key'])) {
            return (string)$source['key'];
        }
        return (empty($source['is_misp_server']) ? 'F' : 'S') . (int)$source['id'];
    }

    // Intersections are [left index, right index, shared count] in row order.
    // A source is a Feed row or a plain array of the same fields.
    public static function summarise(array $feeds, iterable $intersections): array
    {
        $sources = [];
        $serverCount = 0;
        foreach ($feeds as $entry) {
            $source = $entry['Feed'] ?? $entry;
            $key = self::sourceKey($source);
            $sources[$key] = [
                'id' => (int)$source['id'],
                'name' => $source['name'],
                'provider' => $source['provider'],
                'url' => $source['url'] ?? '',
                'size' => (int)$source['values'],
                'isServer' => !empty($source['is_misp_server']),
                'isLocal' => !empty($source['is_local']),
                // The organisation its tile draws: a feed only has a provider name.
                'org' => $source['org'] ?? ['name' => (string)$source['provider']],
                // Found in no other source.
                'unique' => isset($source['unique']) ? (int)$source['unique'] : null,
                'sync' => $source['sync'] ?? null,
                'overlappingPeers' => 0,
            ];
            $serverCount += (int)$sources[$key]['isServer'];
        }

        $keys = array_keys($sources);
        $matrix = array_fill(0, count($sources), []);
        $topPairs = [];
        $comparedPairs = 0;
        $overlappingPairs = 0;
        foreach ($intersections as [$left, $right, $shared]) {
            // Each row holds only its intersections with subsequent sources.
            $matrix[$left][] = $shared;
            if ($shared === null) {
                continue;
            }
            $comparedPairs++;
            if ($shared === 0) {
                continue;
            }
            $overlappingPairs++;
            $leftKey = $keys[$left];
            $rightKey = $keys[$right];
            $sources[$leftKey]['overlappingPeers']++;
            $sources[$rightKey]['overlappingPeers']++;
            if (count($topPairs) < 10 || $shared > $topPairs[9]['shared']) {
                $topPairs[] = ['left' => $leftKey, 'right' => $rightKey, 'shared' => $shared];
                usort($topPairs, function ($a, $b) {
                    return $b['shared'] <=> $a['shared'];
                });
                if (count($topPairs) > 10) {
                    array_pop($topPairs);
                }
            }
        }
        return [
            'sources' => $sources,
            'matrix' => $matrix,
            'comparedPairs' => $comparedPairs,
            'overlappingPairs' => $overlappingPairs,
            'serverCount' => $serverCount,
            'topPairs' => $topPairs,
        ];
    }

    /**
     * How many members of each set no other set holds. $exclude names, per
     * index, more sets to leave out of that one.
     *
     * @param string[] $keys
     * @param array<int, string[]> $exclude
     * @return int[] in the order of $keys
     */
    public static function uniqueCounts(Redis $redis, array $keys, array $exclude = []): array
    {
        $keys = array_values($keys);
        $scratch = 'misp:overlap_scratch:' . bin2hex(random_bytes(8));
        $counts = [];
        foreach ($keys as $index => $key) {
            $others = $keys;
            unset($others[$index]);
            $others = array_merge(array_values($others), $exclude[$index] ?? []);
            $counts[] = empty($others)
                ? (int)$redis->sCard($key)
                : (int)$redis->sDiffStore($scratch, $key, ...$others);
        }
        $redis->del($scratch);
        return $counts;
    }

    /**
     * The verdict on a pair's similarity (shared ÷ either), as Top pairs
     * names it.
     *
     * @return array [key, label]
     */
    public static function verdict(int $shared, int $union): array
    {
        $similarity = $shared / $union;
        if ($shared === $union) {
            return ['identical', __('Identical')];
        }
        if ($similarity >= .95) {
            return ['near', __('Near-identical')];
        }
        if ($similarity >= .5) {
            return ['overlapping', __('Overlapping')];
        }
        return ['complementary', __('Complementary')];
    }

    /**
     * The shared count of every pair of Redis sets, in row order, as
     * summarise() takes them; null when a pair could not be compared.
     *
     * @param string[] $keys
     * @param int[] $sizes the sets' sizes, in the order of $keys
     */
    public static function intersections(Redis $redis, array $keys, array $sizes): Generator
    {
        $sourceCount = count($keys);
        if ($sourceCount < 2) {
            return;
        }
        try {
            // Redis 7 can return counts without transferring the matching values.
            $canCount = $redis->rawCommand('SINTERCARD', 1, $keys[0], 'LIMIT', 1) !== false;
        } catch (RedisException $e) {
            $canCount = false;
        }
        for ($left = 0; $left < $sourceCount - 1; $left++) {
            $counts = [];
            if ($canCount) {
                $pipe = $redis->pipeline();
                for ($right = $left + 1; $right < $sourceCount; $right++) {
                    $pipe->rawCommand('SINTERCARD', 2, $keys[$left], $keys[$right]);
                }
                $counts = $pipe->exec() ?: [];
            }
            for ($right = $left + 1; $right < $sourceCount; $right++) {
                $shared = $counts[$right - $left - 1] ?? false;
                if ($shared === false) {
                    $intersection = $redis->sInter($keys[$left], $keys[$right]);
                    if ($intersection === false) {
                        yield [$left, $right, null];
                        continue;
                    }
                    $shared = count($intersection);
                    unset($intersection);
                }
                $limit = min($sizes[$left], $sizes[$right]);
                yield [$left, $right, $shared <= $limit ? $shared : null];
            }
        }
    }

    public static function percentageLabel(int $shared, int $size): string
    {
        $percentage = 100 * $shared / $size;
        if ($percentage > 0 && $percentage < 0.1) {
            return __('<0.1%');
        }
        if ($percentage > 99.9 && $percentage < 100) {
            return __('>99.9%');
        }
        $rounded = round($percentage, 1);
        return $rounded == round($rounded)
            ? __('%s%%', number_format($rounded))
            : __('%s%%', number_format($rounded, 1));
    }
}
