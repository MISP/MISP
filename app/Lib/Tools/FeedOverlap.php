<?php

class FeedOverlap
{
    public static function sourceKey(array $source): string
    {
        return (empty($source['is_misp_server']) ? 'F' : 'S') . (int)$source['id'];
    }

    // Intersections are [left index, right index, shared count] in row order.
    public static function summarise(array $feeds, iterable $intersections): array
    {
        $sources = [];
        $serverCount = 0;
        foreach ($feeds as $entry) {
            $source = $entry['Feed'];
            $key = self::sourceKey($source);
            $sources[$key] = [
                'id' => (int)$source['id'],
                'name' => $source['name'],
                'provider' => $source['provider'],
                'url' => $source['url'] ?? '',
                'size' => (int)$source['values'],
                'isServer' => !empty($source['is_misp_server']),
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
