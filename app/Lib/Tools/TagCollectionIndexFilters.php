<?php
App::uses('IndexFacetFilters', 'Tools');
App::uses('IndexFilterState', 'Tools');

/**
 * The Filters panel of the tag collections index (Overmind). A reader sees a
 * few collections at most, so every one is read with what it holds and the
 * facets are worked out here; the page then only keeps the ids they leave.
 */
class TagCollectionIndexFilters extends IndexFacetFilters
{
    /** Facet => the values it accepts, null for any. */
    const FACETS = [
        'holds' => ['attribution', 'behaviour', 'classification', 'markings', 'empty'],
        'taxonomy' => null,
        'galaxy' => null,
        'shared' => ['all', 'org'],
        'org' => null,
        'mine' => ['1', '0'],
    ];

    /**
     * The `marking` filter the markings link to, read as on the events index:
     * every piece required, `name` a tag the collection holds, `!name` one it
     * does not, `!namespace` no visible tag of that namespace.
     *
     * @param array $collection a TagCollection row, with its TagCollectionTag (each with its Tag)
     * @param string $value
     * @return bool
     */
    public static function keepsMarking(array $collection, $value)
    {
        $names = $namespaces = [];
        foreach ($collection['TagCollectionTag'] ?? [] as $tct) {
            if (!empty($tct['Tag']['hide_tag'])) {
                continue;
            }
            $name = trim((string)($tct['Tag']['name'] ?? ''));
            $names[$name] = true;
            if (($colon = strpos($name, ':')) > 0) {
                $namespaces[mb_strtolower(substr($name, 0, $colon))] = true;
            }
        }
        foreach (IndexFilterState::pieces($value, '&') as [$piece, $excluded]) {
            if (strpos($piece, ':') === false) {
                if ($excluded && isset($namespaces[mb_strtolower($piece)])) {
                    return false;
                }
            } elseif (isset($names[$piece]) === $excluded) {
                return false;
            }
        }
        return true;
    }

    /**
     * @param array $collection a TagCollection row, with its TagCollectionTag (each with its Tag)
     * @param array $lanes EventCardBatch::lanes() for it
     * @param array $user
     * @return array facet => the values the collection carries
     */
    public static function facetsOf(array $collection, array $lanes, array $user)
    {
        $holds = [];
        foreach (['attribution', 'behaviour', 'classification'] as $lane) {
            if (!empty($lanes['rows'][$lane])) {
                $holds[] = $lane;
            }
        }
        foreach ($lanes['markings']['slots'] ?? [] as $slot) {
            if (!empty($slot['present']) || in_array($slot['kind'] ?? 'marking', ['pinned', 'admiralty'], true)) {
                $holds[] = 'markings';
                break;
            }
        }
        $taxonomies = $galaxies = [];
        foreach ($collection['TagCollectionTag'] ?? [] as $tct) {
            $name = trim((string)($tct['Tag']['name'] ?? ''));
            if (preg_match('/^misp-galaxy:([^=]+)=/', $name, $m)) {
                $galaxies[mb_strtolower($m[1])] = true;
            } elseif (($colon = strpos($name, ':')) > 0) {
                $taxonomies[mb_strtolower(substr($name, 0, $colon))] = true;
            }
        }
        $c = $collection['TagCollection'];
        return [
            'holds' => $holds ?: ['empty'],
            'taxonomy' => array_map('strval', array_keys($taxonomies)),
            'galaxy' => array_map('strval', array_keys($galaxies)),
            'shared' => [empty($c['all_orgs']) ? 'org' : 'all'],
            'org' => [(string)(int)$c['org_id']],
            'mine' => [(int)$c['user_id'] === (int)$user['id'] ? '1' : '0'],
        ];
    }
}
