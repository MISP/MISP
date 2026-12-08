<?php
/**
 * The Filters panel of an index whose filters are facets (Overmind): which
 * facets it offers, how their named parameters read, which rows each value
 * keeps beside the other filters, and the panel list a facet draws as.
 *
 * A subclass names its facets in FACETS. Its rows are row id => facet => the
 * values the row carries, a list since a row can carry several.
 */
abstract class IndexFacetFilters
{
    /** Facet => the values it accepts, null for any. */
    const FACETS = [];

    /**
     * @param array $named request named parameters
     * @return array facet => value, for the facets set to a value they accept
     */
    public static function fromParams(array $named)
    {
        $filters = [];
        foreach (static::FACETS as $name => $accepted) {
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
     * @param array $rows row id => facet => string[]
     * @param array $filters facet => value, as fromParams()
     * @return array ['ids' => the rows every filter keeps, null when none is set,
     *                'counts' => facet => value => rows it keeps beside the other filters]
     */
    public static function apply(array $rows, array $filters)
    {
        $counts = array_fill_keys(array_keys(static::FACETS), []);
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
            foreach (array_keys(static::FACETS) as $name) {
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

    /**
     * A facet as the filter bar's `list` dropdown: its values with the rows
     * each keeps. A facet shows when it tells two values apart, or when it is
     * set, or always with `always` (then with its labels at 0 when no row
     * carries a value). A facet with a fixed set of values reads in that
     * order, the others by count.
     *
     * @param array $counts value => rows it keeps, as apply()'s counts[name]
     * @param string|null $set the facet's value, as fromParams()
     * @param array $spec name, label, icon, group, always; labels (value =>
     *              name, in reading order) and html (value => markup)
     * @return array|null the dropdown child, null when it has nothing to tell
     */
    public static function panelList(array $counts, $set, array $spec)
    {
        $name = $spec['name'];
        $labels = $spec['labels'] ?? [];
        $byCount = [];
        foreach ($counts as $value => $n) {
            $byCount[(string)$value] = (int)$n;
        }
        if (static::FACETS[$name] ?? null) {
            $byCount = array_replace(array_intersect_key(array_flip(array_keys($labels)), $byCount), $byCount);
        }
        $always = !empty($spec['always']);
        if ($always && empty($byCount)) {
            $byCount = array_fill_keys(array_map('strval', array_keys($labels)), 0);
        }
        if (count($byCount) < 2 && $set === null && !$always) {
            return null;
        }
        $options = ['' => __('Any')];
        foreach (array_keys($byCount) as $value) {
            $options[$value] = $labels[$value] ?? $value;
        }
        if ($set !== null && !isset($options[$set])) {
            $options[$set] = $labels[$set] ?? $set;
        }
        return [
            'type' => 'dropdown',
            'display' => 'list',
            'name' => $name,
            'label' => $spec['label'],
            'icon' => $spec['icon'] ?? null,
            'options' => $options,
            'counts' => $byCount,
            'html' => $spec['html'] ?? [],
            'fold' => $spec['fold'] ?? 6,
            'group' => $spec['group'] ?? null,
        ];
    }
}
