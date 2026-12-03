<?php

class FeedOverlap
{
    public static function sourceKey(array $source): string
    {
        return (empty($source['is_misp_server']) ? 'F' : 'S') . (int)$source['id'];
    }

    public static function summarise(array $feeds): array
    {
        $sources = [];
        $matrix = [];
        $pairs = [];
        $comparedPairs = 0;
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
            foreach ($source['ComparedFeed'] ?? [] as $target) {
                $matrix[$key][self::sourceKey($target)] = (int)$target['overlap_count'];
            }
        }

        foreach ($sources as $key => &$source) {
            foreach ($matrix[$key] ?? [] as $peer => $shared) {
                if ($shared > 0) {
                    $source['overlappingPeers']++;
                }
                // Each count occurs in both directions. Count the pair once.
                if (strcmp($key, $peer) < 0) {
                    $comparedPairs++;
                    if ($shared > 0) {
                        $pairs[] = ['left' => $key, 'right' => $peer, 'shared' => $shared];
                    }
                }
            }
        }
        unset($source);
        usort($pairs, function ($a, $b) {
            return $b['shared'] <=> $a['shared']
                ?: strcmp($a['left'], $b['left'])
                ?: strcmp($a['right'], $b['right']);
        });
        return [
            'sources' => $sources,
            'matrix' => $matrix,
            'comparedPairs' => $comparedPairs,
            'overlappingPairs' => count($pairs),
            'serverCount' => $serverCount,
            'topPairs' => array_slice($pairs, 0, 10),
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
        return $percentage == round($percentage)
            ? __('%s%%', number_format($percentage))
            : __('%s%%', number_format($percentage, 1));
    }
}
