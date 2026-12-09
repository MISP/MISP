<?php
if (!class_exists('PullRules', false)) {
    require_once __DIR__ . '/PullRules.php';
}

/**
 * The events index filters, as its URL carries them, copied as the body of a
 * POST /events/index and as a server's pull rules.
 *
 * Values keep the shape the URL gave them: a `key[i]:` list stays a list (a
 * range in the body), anything else stays the string the index splits.
 */
class EventIndexFilterCopy
{
    const UUID = '/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i';

    /**
     * @param IndexFilterState $state
     * @return array unprefixed lowercase name => string|list
     */
    public static function filtersOf(IndexFilterState $state)
    {
        $out = [];
        foreach ($state->filters() as $name => $value) {
            $out[strtolower((string)$name)] = $state->getList($name) ?? $value;
        }
        return $out;
    }

    /**
     * The body of a POST /events/index that lists the same events.
     *
     * @param array $filters see filtersOf()
     * @param int $now
     * @return array
     */
    public static function apiBody(array $filters, $now)
    {
        $readable = self::readable();
        $body = [];
        foreach ($filters as $name => $value) {
            if ($name !== 'date' && in_array($name, $readable, true)) {
                $body[$name] = $value;
            }
        }
        if (isset($filters['date'])) {
            $body = self::withDate($body, ...self::dateBounds($filters['date'], $now));
        }
        return $body;
    }

    /**
     * The pull rules a server would need to pull the same events from a
     * remote that has them: org ids as UUIDs, local ids dropped, what the pull
     * sets itself dropped, each drop with its reason.
     *
     * @param array $filters see filtersOf()
     * @param array $orgUuids org reference as the URL has it (id or name) => UUID
     * @param array $tagNames tag id => name
     * @param int $now
     * @return array rules {tags {OR, NOT}, orgs {OR, NOT}, url_params}, dropped [{key, value, reason}]
     */
    public static function pullRules(array $filters, array $orgUuids, array $tagNames, $now)
    {
        $rules = [
            'tags' => ['OR' => [], 'NOT' => []],
            'orgs' => ['OR' => [], 'NOT' => []],
            'url_params' => [],
        ];
        $dropped = [];
        $drop = function ($key, $value, $reason) use (&$dropped) {
            $dropped[] = ['key' => $key, 'value' => is_array($value) ? implode('|', $value) : (string)$value, 'reason' => $reason];
        };
        $readable = self::readable();
        $tagFilters = [];

        foreach ($filters as $name => $value) {
            switch ($name) {
                case 'org':
                    $missing = [];
                    foreach (self::pieces($value) as [$ref, $excluded]) {
                        $uuid = preg_match(self::UUID, $ref) ? strtolower($ref) : ($orgUuids[$ref] ?? null);
                        if ($uuid === null) {
                            $missing[] = ($excluded ? '!' : '') . $ref;
                            continue;
                        }
                        $rules['orgs'][$excluded ? 'NOT' : 'OR'][] = $uuid;
                    }
                    if ($missing) {
                        $drop('org', $missing, __('No organisation on this instance answers to this, so it has no UUID to give the remote.'));
                    }
                    break;
                case 'tag':
                case 'tags':
                    $tagFilters[$name] = $value;
                    break;
                case 'date':
                    break;
                case 'eventid':
                    $kept = $local = [];
                    foreach (self::pieces($value) as [$id, $excluded]) {
                        if (preg_match(self::UUID, $id)) {
                            $kept[] = ($excluded ? '!' : '') . $id;
                        } else {
                            $local[] = ($excluded ? '!' : '') . $id;
                        }
                    }
                    if ($kept) {
                        $rules['url_params']['eventid'] = implode('|', $kept);
                    }
                    if ($local) {
                        $drop('eventid', $local, __('Event ids are local to this instance; only event UUIDs carry over.'));
                    }
                    break;
                case 'sharinggroup':
                    $drop($name, $value, __('Sharing group ids are local to this instance.'));
                    break;
                case 'email':
                    $drop($name, $value, __('The creator\'s email names a user of this instance.'));
                    break;
                case 'published':
                    $drop($name, $value, __('A pull always asks for published events.'));
                    break;
                case 'minimal':
                case 'include_event_tags_fingerprint':
                    $drop($name, $value, __('The pull sets this itself.'));
                    break;
                default:
                    if (in_array($name, $readable, true)) {
                        $rules['url_params'][$name] = $value;
                    } else {
                        $drop($name, $value, __('The remote\'s events index does not read this filter.'));
                    }
            }
        }

        if (isset($filters['date'])) {
            [$from, $to] = self::dateBounds($filters['date'], $now);
            $rules['url_params'] = self::withDate($rules['url_params'], $from, $to);
            $since = is_array($filters['date']) ? ($filters['date'][0] ?? '') : $filters['date'];
            if ($from !== null && preg_match('/^\s*\d+[dhms]\s*$/i', (string)$since)) {
                $drop('date', $filters['date'], __('A pull rule takes fixed days: kept as Event date from %s.', $from));
            }
        }

        $unknownTags = [];
        $slots = [];
        foreach (['tag', 'tags'] as $name) {
            if (!isset($tagFilters[$name])) {
                continue;
            }
            $value = $tagFilters[$name];
            $allOf = !is_array($value) && strpos($value, '&') !== false && strpos($value, '|') === false;
            $pieces = [];
            foreach (self::pieces($value, $allOf ? '&' : '|') as [$tag, $excluded]) {
                if (ctype_digit($tag)) {
                    if (!isset($tagNames[$tag])) {
                        $unknownTags[] = ($excluded ? '!' : '') . $tag;
                        continue;
                    }
                    $tag = $tagNames[$tag];
                }
                $pieces[] = [$tag, $excluded];
            }
            if ($pieces) {
                $slots[] = ['allOf' => $allOf && count($pieces) > 1, 'pieces' => $pieces];
            }
        }
        // The remote ANDs its `tag` (the Tag rule, any of) with its `tags`.
        $anyOf = array_values(array_filter($slots, function ($slot) {
            return !$slot['allOf'];
        }));
        $allOf = array_values(array_filter($slots, function ($slot) {
            return $slot['allOf'];
        }));
        if ($anyOf) {
            foreach (array_shift($anyOf)['pieces'] as [$tag, $excluded]) {
                $rules['tags'][$excluded ? 'NOT' : 'OR'][] = $tag;
            }
        }
        if ($allOf) {
            $pieces = array_merge(...array_column($allOf, 'pieces'));
            $rules['url_params']['tags'] = self::join($pieces, '&');
        } elseif ($anyOf) {
            $rules['url_params']['tags'] = self::join($anyOf[0]['pieces'], '|');
        }
        if ($unknownTags) {
            $drop('tag', $unknownTags, __('No tag on this instance has this id, so it has no name to give the remote.'));
        }

        foreach (['tags', 'orgs'] as $rule) {
            foreach (['OR', 'NOT'] as $operator) {
                $rules[$rule][$operator] = array_values(array_unique($rules[$rule][$operator]));
            }
        }
        return ['rules' => $rules, 'dropped' => $dropped];
    }

    /**
     * Whether pull rules carry any condition.
     *
     * @param array $rules
     * @return bool
     */
    public static function hasRules(array $rules)
    {
        return !empty($rules['url_params'])
            || !empty(array_filter($rules['tags'])) || !empty(array_filter($rules['orgs']));
    }

    /**
     * Org references pullRules() needs as UUIDs: ids and names.
     *
     * @param array $filters
     * @return string[]
     */
    public static function orgRefs(array $filters)
    {
        $refs = [];
        foreach (self::pieces($filters['org'] ?? '') as [$ref]) {
            if (!preg_match(self::UUID, $ref)) {
                $refs[] = $ref;
            }
        }
        return array_values(array_unique($refs));
    }

    /**
     * Tag ids pullRules() needs as names.
     *
     * @param array $filters
     * @return string[]
     */
    public static function tagIds(array $filters)
    {
        $ids = [];
        foreach (['tag', 'tags'] as $name) {
            foreach (self::pieces($filters[$name] ?? '', '|&') as [$tag]) {
                if (ctype_digit($tag)) {
                    $ids[] = $tag;
                }
            }
        }
        return array_values(array_unique($ids));
    }

    /**
     * The day a date filter bound means, as the index reads it.
     *
     * @param mixed $value
     * @param int $now
     * @return string|null Y-m-d
     */
    public static function day($value, $now)
    {
        $value = trim((string)$value);
        if ($value === '' || $value === '0') {
            return null;
        }
        if (preg_match('/^(\d+)([dhms])$/i', $value, $match)) {
            $seconds = ['d' => 86400, 'h' => 3600, 'm' => 60, 's' => 1][strtolower($match[2])];
            return date('Y-m-d', $now - (int)$match[1] * $seconds);
        }
        $time = ctype_digit($value) ? (int)$value : strtotime($value, $now);
        return $time ? date('Y-m-d', $time) : null;
    }

    private static function readable()
    {
        return array_merge(PullRules::READABLE, PullRules::READABLE_3);
    }

    /**
     * @param string|array $value
     * @param string $separators
     * @return array [value, excluded][]
     */
    private static function pieces($value, $separators = '|')
    {
        $out = [];
        $items = is_array($value) ? $value : preg_split('/[' . preg_quote($separators, '/') . ']/', (string)$value);
        foreach ($items as $piece) {
            $piece = trim((string)$piece);
            if ($piece === '' || $piece === '!') {
                continue;
            }
            $excluded = $piece[0] === '!';
            $out[] = [$excluded ? substr($piece, 1) : $piece, $excluded];
        }
        return $out;
    }

    // `date` is a [from, to] list or a "since", as EventsController reads it.
    private static function dateBounds($value, $now)
    {
        $range = is_array($value) ? array_values($value) : [$value];
        return [self::day($range[0] ?? '', $now), self::day($range[1] ?? '', $now)];
    }

    private static function join(array $pieces, $separator)
    {
        return implode($separator, array_map(function ($piece) {
            return ($piece[1] ? '!' : '') . $piece[0];
        }, $pieces));
    }

    // The stricter bound wins when a URL also carries datefrom / dateuntil.
    private static function withDate(array $params, $from, $to)
    {
        $day = '/^\d{4}-\d{2}-\d{2}$/';
        if ($from !== null) {
            $set = $params['datefrom'] ?? null;
            $params['datefrom'] = is_string($set) && preg_match($day, $set) ? max($set, $from) : ($set ?? $from);
        }
        if ($to !== null) {
            $set = $params['dateuntil'] ?? null;
            $params['dateuntil'] = is_string($set) && preg_match($day, $set) ? min($set, $to) : ($set ?? $to);
        }
        return $params;
    }
}
