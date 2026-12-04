<?php
/**
 * The Filters panel of a galaxy's clusters index (Overmind): which facets it
 * offers, how their named parameters read, and which clusters each value
 * keeps beside the other filters.
 *
 * The rows come from GalaxyCluster::indexFilterRows(): cluster id => facet =>
 * the values the cluster carries (a cluster can both point to clusters and be
 * pointed to, so every facet is a list).
 */
class GalaxyClusterIndexFilters
{
    /** Facet => the values it accepts, null for any. */
    const FACETS = [
        'origin' => ['library', 'local'],
        'published' => ['1', '0'],
        'orgc' => null,
        'distribution' => ['0', '1', '2', '3', '4'],
        'relations' => ['out', 'in', 'none'],
        'relationtype' => null,
        'relatedgalaxy' => null,
        'usage' => ['events', 'none'],
    ];

    /**
     * @param array $named request named parameters
     * @return array facet => value, for the facets set to a value they accept
     */
    public static function fromParams(array $named)
    {
        $filters = [];
        foreach (self::FACETS as $name => $accepted) {
            if (!isset($named[$name]) || is_array($named[$name])) {
                continue;
            }
            $value = trim((string)$named[$name]);
            if ($value === '' || ($accepted !== null && !in_array($value, $accepted, true))) {
                continue;
            }
            $filters[$name] = $value;
        }
        return $filters;
    }

    /**
     * @param array $rows cluster id => facet => string[]
     * @param array $filters facet => value, as fromParams()
     * @return array ['ids' => the clusters every filter keeps, null when none is set,
     *                'counts' => facet => value => clusters it keeps beside the other filters]
     */
    public static function apply(array $rows, array $filters)
    {
        $counts = array_fill_keys(array_keys(self::FACETS), []);
        $ids = [];
        foreach ($rows as $id => $row) {
            $failed = [];
            foreach ($filters as $name => $value) {
                if (!in_array($value, $row[$name] ?? [], true)) {
                    $failed[] = $name;
                    if (count($failed) > 1) {
                        break;
                    }
                }
            }
            if (count($failed) > 1) {
                continue;
            }
            if (empty($failed)) {
                $ids[] = (int)$id;
            }
            // A row missed by one filter only counts for that filter's values
            foreach (array_keys(self::FACETS) as $name) {
                if (!empty($failed) && $failed[0] !== $name) {
                    continue;
                }
                foreach ($row[$name] ?? [] as $value) {
                    $counts[$name][$value] = ($counts[$name][$value] ?? 0) + 1;
                }
            }
        }
        foreach ($counts as &$values) {
            arsort($values);
        }
        unset($values);
        return [
            'ids' => empty($filters) ? null : $ids,
            'counts' => $counts,
        ];
    }
}
