<?php
App::uses('EventOverviewTool', 'Tools/EventOverview');
App::uses('EventTimelineAnalystTool', 'Tools/EventOverview');
App::uses('ValueIntelligenceBuckets', 'Tools/ValueIntelligence');

/**
 * The data behind the Overmind event Timeline tab: loose attributes and
 * objects placed by first_seen / last_seen, by their timestamp or by when
 * the attribute was created, an object spanning its own dates and its
 * attributes'.
 *
 * Under the seen basis a row is dated when it has either end, and an
 * object's attribute with neither takes its object's; under the
 * timestamp and created bases it is a single instant. Objects carry no
 * creation time, so under the created basis an object spans its attributes'
 * alone, and attributes from before MISP 3.0 (created 0) are undated. An
 * undated row is counted, never placed. Dates are microseconds; days are
 * UTC days since the epoch.
 *
 * Analyst data on the events is placed alongside
 * (`EventTimelineAnalystTool`), one instant per entry.
 *
 * Every query is scoped to the events asked for. Visibility is MISP's own
 * read conditions (`EventOverviewTool::aclSql()`), part of the SQL because
 * the row queries are cut with a LIMIT.
 */
class EventSeenTimelineTool
{
    /** Rows returned for one window, past which the response says it is capped. */
    const ITEM_CAP = 2000;

    /** Dated attributes of the returned objects, past which they are fetched per object. */
    const CHILD_INLINE_CAP = 2000;

    /** Dated attributes returned for a single object. */
    const CHILD_CAP = 500;

    const LABEL_MAX = 200;

    const DAY_US = 86400000000;

    const BASIS_SEEN = 'seen';

    const BASIS_TIMESTAMP = 'timestamp';

    const BASIS_CREATED = 'created';

    /** How far past today the histogram reaches before calling dates outside. */
    const SPAN_AHEAD_DAYS = 3653;

    /** The widest span the histogram draws, back from its end. */
    const SPAN_MAX_DAYS = 18263;

    /** @var EventOverviewTool */
    private $overview;

    /** @var Model */
    private $Attribute;

    /** @var Model */
    private $Object;

    /** @var EventTimelineAnalystTool */
    private $analyst;

    public function __construct(?EventOverviewTool $overview = null)
    {
        $this->overview = $overview ?? new EventOverviewTool();
        $this->analyst = new EventTimelineAnalystTool($this->overview);
        $this->Attribute = ClassRegistry::init('MispAttribute');
        $this->Object = ClassRegistry::init('MispObject');
    }

    /**
     * @param array $user
     * @param array $events Event rows (id, org_id, timestamp), the viewed one first
     * @param array $options basis, from, to (`Y-m-d`, inclusive), q, kind or
     *        kinds, types, objects, categories, events
     * @param string $today `Y-m-d`
     * @return array basis, span, histogram, window, items, capped, in_window,
     *         counts, facets
     */
    public function timeline(array $user, array $events, array $options, $today)
    {
        $basis = self::basis($options);
        $tallies = [];
        foreach ($events as $event) {
            $tallies[(int)$event['id']] = $this->tally($user, $event, $basis);
        }
        $analyst = $this->analyst->tally($user, array_map('intval', array_column($events, 'id')), self::analystColumn($basis));
        $merged = self::mergeAnalyst(self::mergeTallies($tallies), $analyst);
        $histogram = self::histogram($merged['starts'], $merged['ends'], $today, $analyst['days']);

        $window = self::window($options, $histogram);
        $items = [];
        $capped = false;
        $inWindow = 0;
        $seenBounds = null;
        if ($window !== null) {
            $acl = $this->acl($user, self::filterEvents(array_column($events, 'id'), $options['events'] ?? []));
            list($items, $capped, $inWindow, $seenBounds) = $this->items($user, $acl, $window, $options);
        }

        return [
            'basis' => $basis,
            'span' => $histogram === null ? null : [
                'from' => $histogram['from'],
                'to' => $histogram['to'],
            ],
            'histogram' => $histogram,
            'window' => $window === null ? null : [
                'from' => gmdate('Y-m-d', $window[0] * 86400),
                'to' => gmdate('Y-m-d', $window[1] * 86400),
            ],
            'items' => $items,
            'capped' => $capped,
            'in_window' => $inWindow,
            'seen_bounds' => $seenBounds,
            'counts' => [
                'attributes' => $merged['attributes'],
                'objects' => $merged['objects'],
                'dated' => $merged['attributes'] + $merged['objects'],
                'analyst' => $merged['analyst'],
                'undated' => $merged['undated'],
                'undated_attributes' => $merged['undated_attributes'],
                'undated_objects' => $merged['undated_objects'],
                'outside' => $histogram['outside'] ?? 0,
            ],
            'facets' => array_map(function ($counts) {
                return (object)$counts;
            }, $merged['facets']),
        ];
    }

    /**
     * The dated attributes of one object, for an object whose children were
     * not inlined.
     *
     * @param array $user
     * @param array $events Event rows the object may belong to
     * @param int $objectId
     * @param array $options basis
     * @return array|null children, capped; null when the object is not visible
     */
    public function objectChildren(array $user, array $events, $objectId, array $options = [])
    {
        $acl = $this->acl($user, array_column($events, 'id'));
        list(, $o, $e) = $this->overview->aliases();
        $objects = $this->rows(
            "SELECT $o.id FROM objects $o JOIN events $e ON $e.id = $o.event_id"
            . " WHERE $o.id = ? AND $o.event_id IN (" . $acl['events'] . ") AND $o.deleted = FALSE"
            . ' AND ' . $acl['object'],
            [(int)$objectId]
        );
        if (empty($objects)) {
            return null;
        }
        $children = $this->children($acl, self::basis($options), [(int)$objectId], self::CHILD_CAP + 1);
        $rows = $children[(int)$objectId] ?? [];
        return [
            'children' => array_slice($rows, 0, self::CHILD_CAP),
            'capped' => count($rows) > self::CHILD_CAP,
        ];
    }

    /**
     * The events' ids as an SQL list and the user's read conditions over
     * `Attribute`, `Object` and `Event`.
     */
    private function acl(array $user, array $eventIds)
    {
        $eventIds = array_map('intval', $eventIds);
        return [
            'ids' => $eventIds,
            'events' => empty($eventIds) ? '0' : implode(', ', $eventIds),
            'attribute' => $this->overview->aclSql($user, 'Attribute'),
            'object' => $this->overview->aclSql($user, 'Object'),
        ];
    }

    /**
     * Start and end days, undated count and facet counts for one event,
     * cached on the event's timestamp and the reader's scope.
     */
    private function tally(array $user, array $event, $basis)
    {
        $scope = $this->overview->scope($user, $event);
        return $this->overview->cached('timeline-v4-' . $basis, $event, $scope, function () use ($user, $event, $basis) {
            return $this->computeTally($this->acl($user, [(int)$event['id']]), $basis);
        });
    }

    private function computeTally(array $acl, $basis)
    {
        $tally = [
            'starts' => [], 'ends' => [], 'attributes' => 0, 'objects' => 0, 'undated' => 0,
            'undated_attributes' => 0, 'undated_objects' => 0,
            'facets' => ['types' => [], 'objects' => [], 'categories' => []],
        ];
        list($a) = $this->overview->aliases();
        $loose = $this->looseFrom($acl);
        $objects = '(' . $this->envelopeSql($acl, $basis) . ') env';
        foreach (['starts' => 's', 'ends' => 'e'] as $key => $column) {
            $source = [
                'attributes' => 'SELECT FLOOR(' . self::dateSql($basis, $a, $column) . ' / ' . self::DAY_US . ') AS d,'
                    . ' COUNT(*) AS n ' . $loose . ' GROUP BY d',
                'objects' => 'SELECT FLOOR(env.' . $column . ' / ' . self::DAY_US . ') AS d, COUNT(*) AS n'
                    . ' FROM ' . $objects . ' GROUP BY d',
            ];
            foreach ($source as $kind => $sql) {
                foreach ($this->rows($sql) as $r) {
                    if ($r['d'] === null) {
                        if ($key === 'starts') {
                            $tally['undated'] += (int)$r['n'];
                            $tally['undated_' . $kind] += (int)$r['n'];
                        }
                        continue;
                    }
                    $day = (int)$r['d'];
                    $tally[$key][$day] = ($tally[$key][$day] ?? 0) + (int)$r['n'];
                    if ($key === 'starts') {
                        $tally[$kind] += (int)$r['n'];
                    }
                }
            }
        }
        $facets = [
            ['types', 'type', "SELECT $a.type AS f, $a.category AS c, COUNT(*) AS n " . $loose
                . ' AND ' . self::datedSql($basis, $a) . " GROUP BY $a.type, $a.category"],
            ['objects', 'name', 'SELECT env.name AS f, env.category AS c, COUNT(*) AS n FROM ' . $objects
                . ' WHERE env.s IS NOT NULL GROUP BY env.name, env.category'],
        ];
        foreach ($facets as list($facet, , $sql)) {
            foreach ($this->rows($sql) as $r) {
                $n = (int)$r['n'];
                $tally['facets'][$facet][$r['f']] = ($tally['facets'][$facet][$r['f']] ?? 0) + $n;
                $category = (string)$r['c'];
                $tally['facets']['categories'][$category] = ($tally['facets']['categories'][$category] ?? 0) + $n;
            }
        }
        return $tally;
    }

    /**
     * Several events' tallies as one, with the dated rows per event as a facet.
     *
     * @param array $tallies event id => tally
     * @return array
     */
    public static function mergeTallies(array $tallies)
    {
        $merged = [
            'starts' => [], 'ends' => [], 'attributes' => 0, 'objects' => 0, 'undated' => 0,
            'undated_attributes' => 0, 'undated_objects' => 0,
            'facets' => ['types' => [], 'objects' => [], 'categories' => [], 'events' => []],
        ];
        foreach ($tallies as $eventId => $tally) {
            foreach (['starts', 'ends'] as $key) {
                foreach ($tally[$key] as $day => $n) {
                    $merged[$key][$day] = ($merged[$key][$day] ?? 0) + $n;
                }
            }
            foreach (['attributes', 'objects', 'undated', 'undated_attributes', 'undated_objects'] as $key) {
                $merged[$key] += $tally[$key] ?? 0;
            }
            foreach ($tally['facets'] as $facet => $counts) {
                foreach ($counts as $name => $n) {
                    $merged['facets'][$facet][$name] = ($merged['facets'][$facet][$name] ?? 0) + $n;
                }
            }
            $merged['facets']['events'][$eventId] = $tally['attributes'] + $tally['objects'];
        }
        foreach (['types', 'objects', 'categories'] as $facet) {
            arsort($merged['facets'][$facet]);
        }
        return $merged;
    }

    /**
     * Merged tallies with the analyst entries counted, in all and per event.
     *
     * @param array $merged From mergeTallies()
     * @param array $analyst From EventTimelineAnalystTool::tally()
     * @return array
     */
    public static function mergeAnalyst(array $merged, array $analyst)
    {
        $merged['analyst'] = (int)($analyst['total'] ?? 0);
        foreach ($analyst['events'] ?? [] as $eventId => $n) {
            $merged['facets']['events'][$eventId] = ($merged['facets']['events'][$eventId] ?? 0) + $n;
        }
        return $merged;
    }

    /**
     * When an analyst entry is placed: when it was last modified on the
     * timestamp basis, when it was written otherwise.
     */
    public static function analystColumn($basis)
    {
        return $basis === self::BASIS_TIMESTAMP ? 'modified' : 'created';
    }

    /**
     * How many rows are seen in each bucket of the span: a row counts in every
     * bucket between its first and last day, a row with one end only in that
     * end's bucket.
     *
     * The span runs from the earliest day to the latest, but stops
     * SPAN_AHEAD_DAYS past today and reaches back at most SPAN_MAX_DAYS; rows
     * wholly beyond it are counted in `outside`.
     *
     * @param array $starts day => rows starting that day
     * @param array $ends day => rows ending that day
     * @param string $today `Y-m-d`
     * @param array $marks day => analyst entries placed that day, counted in
     *        their bucket's `analyst` as well as its `count`
     * @return array|null from, to, unit, max, bars (from, to, label, count,
     *         analyst), outside
     */
    public static function histogram(array $starts, array $ends, $today, array $marks = [])
    {
        $days = array_merge(array_keys($starts), array_keys($ends), array_keys($marks));
        if (empty($days)) {
            return null;
        }
        $todayDay = intdiv((int)(new DateTimeImmutable($today . ' 00:00:00', new DateTimeZone('UTC')))
            ->getTimestamp(), 86400);
        $to = min(max($days), $todayDay + self::SPAN_AHEAD_DAYS);
        $from = max(min($days), $to - self::SPAN_MAX_DAYS + 1);
        if ($from > $to) {
            return null;
        }
        $fromDate = gmdate('Y-m-d', $from * 86400);
        $toDate = gmdate('Y-m-d', $to * 86400);
        $unit = ValueIntelligenceBuckets::unitForSpan($to - $from + 1, [
            ['days' => 45, 'unit' => ValueIntelligenceBuckets::DAY],
            ['days' => 370, 'unit' => ValueIntelligenceBuckets::WEEK],
            ['days' => null, 'unit' => ValueIntelligenceBuckets::MONTH],
        ]);
        $series = ValueIntelligenceBuckets::series($fromDate, $toDate, $unit);
        $index = ValueIntelligenceBuckets::locate($series);
        $count = count($series);
        $bucketOf = function ($day) use ($from, $to, $index, $count) {
            if ($day < $from) {
                return -1;
            }
            return $day > $to ? $count : $index[gmdate('Y-m-d', $day * 86400)];
        };

        $delta = array_fill(0, $count + 1, 0);
        $outside = 0;
        foreach ($starts as $day => $n) {
            $bucket = max(0, $bucketOf((int)$day));
            if ($bucket >= $count) {
                $outside += $n;
                continue;
            }
            $delta[$bucket] += $n;
        }
        foreach ($ends as $day => $n) {
            $bucket = $bucketOf((int)$day);
            if ($bucket < 0) {
                $outside += $n;
            }
            if ($bucket < $count) {
                $delta[$bucket + 1] -= $n;
            }
        }

        $marked = array_fill(0, $count, 0);
        foreach ($marks as $day => $n) {
            $bucket = $bucketOf((int)$day);
            if ($bucket < 0 || $bucket >= $count) {
                $outside += $n;
                continue;
            }
            $marked[$bucket] += $n;
        }

        $bars = [];
        $running = 0;
        $max = 0;
        foreach ($series as $position => $bucket) {
            $running += $delta[$position];
            $total = $running + $marked[$position];
            $max = max($max, $total);
            $bars[] = [
                'from' => $bucket['from'],
                'to' => $bucket['to'],
                'label' => $bucket['title'],
                'count' => $total,
                'analyst' => $marked[$position],
            ];
        }
        return [
            'from' => $fromDate,
            'to' => $toDate,
            'unit' => $unit,
            'max' => $max,
            'bars' => $bars,
            'outside' => $outside,
        ];
    }

    /**
     * The window asked for, clamped to whole days, or the histogram's span.
     *
     * @param array $options from, to (`Y-m-d`)
     * @param array|null $histogram
     * @return array|null [first day, last day]
     */
    public static function window(array $options, $histogram)
    {
        $day = function ($date) {
            if (!is_string($date) || !preg_match('/^\d{4}-\d{2}-\d{2}$/', $date)) {
                return null;
            }
            $parsed = DateTimeImmutable::createFromFormat('!Y-m-d', $date, new DateTimeZone('UTC'));
            return $parsed === false ? null : intdiv($parsed->getTimestamp(), 86400);
        };
        $from = $day($options['from'] ?? null);
        $to = $day($options['to'] ?? null);
        if ($histogram !== null) {
            $from = $from ?? $day($histogram['from']);
            $to = $to ?? $day($histogram['to']);
        }
        if ($from === null || $to === null) {
            return null;
        }
        return $from <= $to ? [$from, $to] : [$to, $from];
    }

    /**
     * The rows overlapping the window, earliest first, at most ITEM_CAP.
     *
     * @return array [items, capped, rows in window, seen bounds in microseconds]
     */
    private function items(array $user, array $acl, array $window, array $options)
    {
        if ($acl['events'] === '0') {
            return [[], false, 0, null];
        }
        $basis = self::basis($options);
        $lower = $window[0] * self::DAY_US;
        $upper = ($window[1] + 1) * self::DAY_US - 1;
        $want = self::wanted($options);

        $parts = [];
        if ($want['attributes']) {
            $parts['attributes'] = $this->attributeFilter($acl, $basis, $options, $lower, $upper);
        }
        if ($want['objects']) {
            $parts['objects'] = $this->objectFilter($acl, $basis, $options, $lower, $upper);
        }

        $attributes = $objects = [];
        if (isset($parts['attributes'])) {
            list($sql, $params) = $parts['attributes'];
            list($a) = $this->overview->aliases();
            $attributes = $this->withValues($this->rows(
                "SELECT $a.id, $a.uuid, $a.event_id, $a.type,"
                . " $a.category, $a.to_ids,"
                . " $a.value1_id, $a.value2_id,"
                . " $a.first_seen, $a.last_seen, $a.timestamp,"
                . " $a.created,"
                . ' ' . self::dateSql($basis, $a, 's') . ' AS s, '
                . self::dateSql($basis, $a, 'e') . ' AS e ' . $sql
                . " ORDER BY s, $a.id LIMIT " . (self::ITEM_CAP + 1),
                $params
            ));
        }
        if (isset($parts['objects'])) {
            list($sql, $params) = $parts['objects'];
            $objects = $this->rows(
                'SELECT env.* ' . $sql . ' ORDER BY env.s, env.id LIMIT ' . (self::ITEM_CAP + 1),
                $params
            );
        }

        $analyst = [];
        $column = self::analystColumn($basis);
        $first = $window[0] * 86400;
        $last = ($window[1] + 1) * 86400 - 1;
        $q = $options['q'] ?? null;
        if ($want['analyst']) {
            $analyst = $this->analyst->rowsInWindow($user, $acl['ids'], $column, $first, $last, $q, self::ITEM_CAP);
        }

        $merged = self::mergeRows($attributes, $objects, self::ITEM_CAP, $analyst);
        $capped = count($attributes) + count($objects) + count($analyst) > self::ITEM_CAP;
        $inWindow = count($merged);
        // Analyst timestamps belong to the full activity span only. When
        // capped, include unseen rows in the existing count queries.
        $starts = array_column($attributes, 's');
        $ends = array_column($attributes, 'e');
        foreach ($objects as $object) {
            $starts[] = $object['s'];
            $ends[] = $object['e'];
        }
        if ($capped) {
            $inWindow = 0;
            foreach ($parts as $kind => $part) {
                list($sql, $params) = $part;
                $select = 'SELECT COUNT(*) AS n';
                if ($basis === self::BASIS_SEEN) {
                    $start = $kind === 'objects' ? 'env.s' : self::dateSql($basis, $a, 's');
                    $end = $kind === 'objects' ? 'env.e' : self::dateSql($basis, $a, 'e');
                    $select .= ", MIN($start) AS earliest, MAX($end) AS latest";
                }
                $summary = $this->rows($select . ' ' . $sql, $params)[0];
                $inWindow += (int)$summary['n'];
                if (isset($summary['earliest'])) {
                    $starts[] = $summary['earliest'];
                    $ends[] = $summary['latest'];
                }
            }
            if ($want['analyst']) {
                $inWindow += $this->analyst->countInWindow($user, $acl['ids'], $column, $first, $last, $q);
            }
        }
        $analystItems = $this->analyst->items($user, array_values(array_filter($merged, function ($row) {
            return $row['kind'] === 'analyst';
        })), $column);

        $objectIds = [];
        $childTotal = 0;
        foreach ($merged as $row) {
            if ($row['kind'] === 'object') {
                $objectIds[] = (int)$row['id'];
                $childTotal += (int)$row['dated_children'];
            }
        }
        $titles = $this->objectTitles($acl, $objectIds);
        $children = [];
        if (!empty($objectIds) && $childTotal <= self::CHILD_INLINE_CAP) {
            $children = $this->children($acl, $basis, $objectIds, self::CHILD_INLINE_CAP + 1);
        }
        $inline = !empty($objectIds) && $childTotal <= self::CHILD_INLINE_CAP;

        $items = [];
        foreach ($merged as $row) {
            if ($row['kind'] === 'analyst') {
                $items[] = array_shift($analystItems);
                continue;
            }
            if ($row['kind'] === 'attribute') {
                $items[] = self::attributeItem($row);
                continue;
            }
            $item = self::objectItem($row);
            $item['title'] = $titles[(int)$row['id']] ?? null;
            $item['children'] = $inline ? ($children[(int)$row['id']] ?? []) : null;
            $items[] = $item;
        }
        $seenBounds = $basis === self::BASIS_SEEN && $starts
            ? ['from' => (int)min($starts), 'to' => (int)max($ends)]
            : null;
        return [$items, $capped, $inWindow, $seenBounds];
    }

    /**
     * Two lists already sorted by start, as one, the first $cap of them.
     *
     * @return array rows, each tagged with its kind
     */
    public static function mergeRows(array $attributes, array $objects, $cap, array $analyst = [])
    {
        $rows = [];
        foreach ($attributes as $row) {
            $rows[] = ['kind' => 'attribute'] + $row;
        }
        foreach ($objects as $row) {
            $rows[] = ['kind' => 'object'] + $row;
        }
        foreach ($analyst as $row) {
            $rows[] = ['kind' => 'analyst'] + $row;
        }
        usort($rows, function ($a, $b) {
            return [(int)$a['s'], $a['kind'], (int)$a['id']] <=> [(int)$b['s'], $b['kind'], (int)$b['id']];
        });
        return array_slice($rows, 0, $cap);
    }

    /**
     * Which kinds of row the filter can match. `kinds` lists those shown;
     * without it, `kind` picks attributes or objects alone. A type picks
     * attributes, an object name objects, both pick both; analyst data has
     * no type, name or category.
     */
    public static function wanted(array $options)
    {
        $kinds = $options['kinds'] ?? null;
        if (is_array($kinds)) {
            $on = array_fill_keys($kinds, true);
        } else {
            $kind = $options['kind'] ?? null;
            $on = [
                'attribute' => $kind !== 'object',
                'object' => $kind !== 'attribute',
                'analyst' => !in_array($kind, ['attribute', 'object'], true),
            ];
        }
        $types = !empty($options['types']);
        $objects = !empty($options['objects']);
        return [
            'attributes' => !empty($on['attribute']) && ($types || !$objects),
            'objects' => !empty($on['object']) && ($objects || !$types),
            'analyst' => !empty($on['analyst']) && !$types && !$objects && empty($options['categories']),
        ];
    }

    /**
     * The events of the view, narrowed to those asked for.
     */
    public static function filterEvents(array $eventIds, array $wanted)
    {
        $eventIds = array_map('intval', $eventIds);
        if (empty($wanted)) {
            return $eventIds;
        }
        return array_values(array_intersect($eventIds, array_map('intval', $wanted)));
    }

    private function attributeFilter(array $acl, $basis, array $options, $lower, $upper)
    {
        list($a) = $this->overview->aliases();
        $sql = $this->looseFrom($acl) . ' AND ' . self::datedSql($basis, $a)
            . ' AND ' . self::dateSql($basis, $a, 's') . ' <= ? AND ' . self::dateSql($basis, $a, 'e') . ' >= ?';
        $params = [$upper, $lower];
        if (!empty($options['types'])) {
            $sql .= " AND $a.type IN (" . self::placeholders($options['types']) . ')';
            $params = array_merge($params, array_values($options['types']));
        }
        if (!empty($options['categories'])) {
            $sql .= " AND $a.category IN (" . self::placeholders($options['categories']) . ')';
            $params = array_merge($params, array_values($options['categories']));
        }
        if (isset($options['q']) && trim($options['q']) !== '') {
            $like = '%' . self::escapeLike(trim($options['q'])) . '%';
            $sql .= ' AND ' . $this->valueSearchSql($like);
        }
        return [$sql, $params];
    }

    private function objectFilter(array $acl, $basis, array $options, $lower, $upper)
    {
        $sql = 'FROM (' . $this->envelopeSql($acl, $basis) . ') env'
            . ' WHERE env.s IS NOT NULL AND env.s <= ? AND env.e >= ?';
        $params = [$upper, $lower];
        if (!empty($options['objects'])) {
            $sql .= ' AND env.name IN (' . self::placeholders($options['objects']) . ')';
            $params = array_merge($params, array_values($options['objects']));
        }
        if (!empty($options['categories'])) {
            $sql .= ' AND env.category IN (' . self::placeholders($options['categories']) . ')';
            $params = array_merge($params, array_values($options['categories']));
        }
        if (isset($options['q']) && trim($options['q']) !== '') {
            $like = '%' . self::escapeLike(mb_strtolower(trim($options['q']))) . '%';
            list($a, $o, $e) = $this->overview->aliases();
            $sql .= " AND (LOWER(env.name) LIKE ? OR EXISTS (SELECT 1 FROM attributes $a"
                . " JOIN events $e ON $e.id = $a.event_id"
                . " JOIN objects $o ON $o.id = $a.object_id"
                . " WHERE $a.object_id = env.id AND $a.deleted = FALSE AND " . $acl['attribute']
                . ' AND ' . $this->valueSearchSql($like) . '))';
            $params[] = $like;
        }
        return [$sql, $params];
    }

    /**
     * Match Pivot Explorer's card title, including when children are lazy
     * or the identifying attribute has no date. Resolve only winning values.
     */
    private function objectTitles(array $acl, array $ids)
    {
        if (!$ids) {
            return [];
        }
        list($a, $o, $e) = $this->overview->aliases();
        // For equal priority and IDS status the earliest attribute wins.
        // No event_id in the objects join: MariaDB would then read the whole
        // event once per object.
        $rows = $this->rows(
            "SELECT $o.id AS object_id, $o.template_uuid, $o.template_version,"
            . " $a.object_relation, $a.to_ids, MIN($a.id) AS lead_id"
            . " FROM attributes $a JOIN events $e ON $e.id = $a.event_id"
            . " JOIN objects $o ON $o.id = $a.object_id"
            . " WHERE $o.id IN (" . self::placeholders($ids) . ')'
            . " AND $a.deleted = FALSE AND $o.deleted = FALSE AND $a.value1_id IS NOT NULL"
            . ' AND ' . $acl['attribute'] . ' AND ' . $acl['object']
            . " GROUP BY $o.id, $o.template_uuid, $o.template_version, $a.object_relation, $a.to_ids",
            $ids
        );
        $priorities = ClassRegistry::init('ObjectTemplate')->uiPrioritiesFor($rows);
        $best = [];
        foreach ($rows as $row) {
            $id = (int)$row['object_id'];
            $key = $row['template_uuid'] . '.' . (int)$row['template_version'];
            $priority = $priorities[$key][$row['object_relation']] ?? 0;
            $score = [$priority, (int)$row['to_ids'], -(int)$row['lead_id']];
            if (!isset($best[$id]) || $score > $best[$id]['score']) {
                $best[$id] = ['score' => $score, 'id' => (int)$row['lead_id']];
            }
        }
        if (!$best) {
            return [];
        }
        $values = $this->rows(
            "SELECT $a.object_id, $a.value1_id, $a.value2_id FROM attributes $a"
            . " JOIN events $e ON $e.id = $a.event_id"
            . " JOIN objects $o ON $o.id = $a.object_id"
            . " WHERE $a.id IN (" . self::placeholders($best) . ')'
            . " AND $a.deleted = FALSE AND $o.deleted = FALSE"
            . ' AND ' . $acl['attribute'] . ' AND ' . $acl['object'],
            array_column($best, 'id')
        );
        $titles = [];
        foreach ($this->withValues($values) as $row) {
            $titles[(int)$row['object_id']] = self::label($row['value1'], $row['value2']);
        }
        return $titles;
    }

    /**
     * Dated attributes of the given objects, by object id, earliest first.
     */
    private function children(array $acl, $basis, array $objectIds, $limit)
    {
        list($a, $o, $e) = $this->overview->aliases();
        $rows = $this->withValues($this->rows(
            "SELECT $a.id, $a.uuid, $a.event_id, $a.object_id,"
            . " $a.object_relation, $a.type, $a.category, $a.to_ids,"
            . " $a.value1_id, $a.value2_id,"
            . " $a.first_seen, $a.last_seen, $a.timestamp, $a.created,"
            . ' ' . self::childDateSql($basis, $a, $o, 's') . ' AS s, '
            . self::childDateSql($basis, $a, $o, 'e') . ' AS e'
            . " FROM attributes $a JOIN events $e ON $e.id = $a.event_id"
            . " JOIN objects $o ON $o.id = $a.object_id"
            . " WHERE $a.object_id IN (" . self::placeholders($objectIds) . ')'
            . " AND $a.event_id IN (" . $acl['events'] . ") AND $a.deleted = FALSE"
            . " AND $o.deleted = FALSE AND " . self::childDatedSql($basis, $a, $o)
            . ' AND ' . $acl['attribute'] . ' AND ' . $acl['object']
            . " ORDER BY $a.object_id, s, $a.id LIMIT " . (int)$limit,
            array_map('intval', $objectIds)
        ));
        $children = [];
        foreach ($rows as $row) {
            $children[(int)$row['object_id']][] = self::childItem($row, $basis);
        }
        return $children;
    }

    /**
     * An object's attribute; under the seen basis one placed by its object's
     * dates says so.
     */
    public static function childItem(array $row, $basis)
    {
        $item = self::attributeItem($row);
        if ($basis === self::BASIS_SEEN && $item['first_seen'] === null && $item['last_seen'] === null) {
            $item['inherits_seen'] = true;
        }
        return $item;
    }

    public static function attributeItem(array $row)
    {
        $item = [
            'kind' => 'attribute',
            'id' => (int)$row['id'],
            'uuid' => $row['uuid'],
            'event_id' => (int)$row['event_id'],
            'label' => self::label($row['value1'], $row['value2'] ?? ''),
            'type' => $row['type'],
            'category' => $row['category'],
            'to_ids' => !empty($row['to_ids']),
            'first_seen' => self::micro($row['first_seen']),
            'last_seen' => self::micro($row['last_seen']),
            'timestamp' => self::secondsToMicro($row['timestamp'] ?? null),
            'created' => self::secondsToMicro($row['created'] ?? null),
            'start' => self::micro($row['s']),
            'end' => self::micro($row['e']),
        ];
        if (isset($row['object_relation'])) {
            $item['relation'] = $row['object_relation'];
        }
        return $item;
    }

    public static function objectItem(array $row)
    {
        return [
            'kind' => 'object',
            'id' => (int)$row['id'],
            'uuid' => $row['uuid'],
            'event_id' => (int)$row['event_id'],
            'label' => $row['name'],
            'category' => $row['category'],
            'first_seen' => self::micro($row['ofs']),
            'last_seen' => self::micro($row['ols']),
            'timestamp' => self::secondsToMicro($row['ots'] ?? null),
            'start' => self::micro($row['s']),
            'end' => self::micro($row['e']),
            'children_count' => (int)$row['dated_children'],
        ];
    }

    /**
     * An attribute's value as MISP shows it, a composite joined by a pipe,
     * cut to LABEL_MAX characters.
     */
    public static function label($value1, $value2)
    {
        $value = (string)$value1;
        if ((string)$value2 !== '') {
            $value .= '|' . $value2;
        }
        if (mb_strlen($value) > self::LABEL_MAX) {
            $value = mb_substr($value, 0, self::LABEL_MAX - 1) . '…';
        }
        return $value;
    }

    private static function micro($value)
    {
        return $value === null ? null : (int)$value;
    }

    private static function secondsToMicro($value)
    {
        return empty($value) ? null : (int)$value * 1000000;
    }

    /**
     * One row per visible object of the events, with its own dates (ofs, ols,
     * ots), the span of its visible dated attributes folded in (s, e) and how
     * many of those there are.
     */
    private function envelopeSql(array $acl, $basis)
    {
        list($a, $o, $e) = $this->overview->aliases();
        $category = $this->Object->getDataSource()->name('meta-category');
        $index = $this->Object->liveObjectIndex();
        $inner = "SELECT $o.id, $o.uuid, $o.event_id, $o.name,"
            . " $o.$category AS category, $o.first_seen AS ofs, $o.last_seen AS ols,"
            . " $o.timestamp AS ots,"
            . ' ' . self::dateSql($basis, $o, 's') . ' AS os, ' . self::dateSql($basis, $o, 'e') . ' AS oe,'
            . ' MIN(' . self::dateSql($basis, $a, 's') . ') AS amin,'
            . ' MAX(' . self::dateSql($basis, $a, 'e') . ') AS amax,'
            . " COUNT($a.id) AS dated_children"
            . " FROM objects $o" . ($index === null ? '' : ' FORCE INDEX (' . $index . ')')
            . " JOIN events $e ON $e.id = $o.event_id"
            . " LEFT JOIN attributes $a ON $a.object_id = $o.id AND $a.deleted = FALSE"
            . ' AND ' . self::childDatedSql($basis, $a, $o) . ' AND ' . $acl['attribute']
            . " WHERE $o.event_id IN (" . $acl['events'] . ") AND $o.deleted = FALSE AND " . $acl['object']
            . " GROUP BY $o.id, $o.uuid, $o.event_id, $o.name, $o.$category,"
            . " $o.first_seen, $o.last_seen, $o.timestamp";
        return 'SELECT t.id, t.uuid, t.event_id, t.name, t.category, t.ofs, t.ols, t.ots, t.dated_children,'
            . ' LEAST(COALESCE(t.os, t.amin), COALESCE(t.amin, t.os)) AS s,'
            . ' GREATEST(COALESCE(t.oe, t.amax), COALESCE(t.amax, t.oe)) AS e'
            . ' FROM (' . $inner . ') t';
    }

    /**
     * FROM … WHERE for the events' loose attributes the user may read, pinned
     * to MispAttribute::looseAttributeIndex().
     */
    private function looseFrom(array $acl)
    {
        list($a, $o, $e) = $this->overview->aliases();
        $index = $this->Attribute->looseAttributeIndex();
        return "FROM attributes $a" . ($index === null ? '' : ' FORCE INDEX (' . $index . ')')
            . " JOIN events $e ON $e.id = $a.event_id"
            . " LEFT JOIN objects $o ON $o.id = $a.object_id"
            . " WHERE $a.event_id IN (" . $acl['events'] . ") AND $a.object_id = 0"
            . " AND $a.deleted = FALSE AND " . $acl['attribute'];
    }

    /**
     * The basis asked for, seen dates unless another known one is.
     */
    public static function basis(array $options)
    {
        $basis = $options['basis'] ?? null;
        return in_array($basis, [self::BASIS_TIMESTAMP, self::BASIS_CREATED], true) ? $basis : self::BASIS_SEEN;
    }

    /**
     * The start (s) or end (e) of a row in microseconds: the earlier or later
     * seen date, whichever ends it has, or its timestamp or creation time,
     * NULL when unset.
     */
    public static function dateSql($basis, $alias, $end)
    {
        if ($basis === self::BASIS_TIMESTAMP) {
            return "(NULLIF($alias.timestamp, 0) * 1000000)";
        }
        if ($basis === self::BASIS_CREATED) {
            // A NULL typed as a number: PostgreSQL reads a bare one in a derived table as text
            return self::isAttribute($alias) ? "(NULLIF($alias.created, 0) * 1000000)" : 'NULLIF(0, 0)';
        }
        $first = "COALESCE($alias.first_seen, $alias.last_seen)";
        $last = "COALESCE($alias.last_seen, $alias.first_seen)";
        return ($end === 's' ? 'LEAST' : 'GREATEST') . "($first, $last)";
    }

    public static function datedSql($basis, $alias)
    {
        if ($basis === self::BASIS_TIMESTAMP) {
            return "$alias.timestamp > 0";
        }
        if ($basis === self::BASIS_CREATED) {
            return self::isAttribute($alias) ? "$alias.created > 0" : '1 = 0';
        }
        return "($alias.first_seen IS NOT NULL OR $alias.last_seen IS NOT NULL)";
    }

    /**
     * dateSql() for an object's attribute ($a) inside its object ($o).
     */
    public static function childDateSql($basis, $a, $o, $end)
    {
        $own = self::dateSql($basis, $a, $end);
        if ($basis !== self::BASIS_SEEN) {
            return $own;
        }
        return "COALESCE($own, " . self::dateSql($basis, $o, $end) . ')';
    }

    /**
     * datedSql() for an object's attribute ($a) inside its object ($o).
     */
    public static function childDatedSql($basis, $a, $o)
    {
        $own = self::datedSql($basis, $a);
        if ($basis !== self::BASIS_SEEN) {
            return $own;
        }
        return "($own OR " . self::datedSql($basis, $o) . ')';
    }

    /**
     * Whether an alias, bare or quoted as EventOverviewTool::aliases() quotes
     * it, names the attributes.
     */
    private static function isAttribute($alias)
    {
        return trim($alias, '`"') === 'Attribute';
    }

    private static function placeholders(array $values)
    {
        return implode(', ', array_fill(0, count($values), '?'));
    }

    private static function escapeLike($value)
    {
        return addcslashes($value, '%_\\');
    }

    /**
     * Rows read with value1_id / value2_id, given their value text cut as
     * the labels need it; the ids, which never leave the instance, dropped.
     */
    private function withValues(array $rows)
    {
        $ids = [];
        foreach ($rows as $row) {
            foreach (['value1_id', 'value2_id'] as $key) {
                if (!empty($row[$key])) {
                    $ids[(int)$row[$key]] = true;
                }
            }
        }
        $texts = empty($ids) ? [] : $this->dictionary()->fetchValues(array_keys($ids));
        $cut = function ($id) use ($texts) {
            return $id ? mb_substr((string)($texts[$id] ?? ''), 0, self::LABEL_MAX + 1) : '';
        };
        foreach ($rows as &$row) {
            $row['value1'] = $cut((int)($row['value1_id'] ?? 0));
            $row['value2'] = $cut((int)($row['value2_id'] ?? 0));
            unset($row['value1_id'], $row['value2_id']);
        }
        unset($row);
        return $rows;
    }

    /**
     * An attribute whose value1 or value2 matches $like, the dictionary read
     * per row: the event bounds the rows, so nothing reads it whole.
     */
    private function valueSearchSql($like)
    {
        $dictionary = $this->dictionary();
        return '(' . $dictionary->likeCondition('Attribute.value1_id', $like)->value
            . ' OR ' . $dictionary->likeCondition('Attribute.value2_id', $like)->value . ')';
    }

    private function dictionary()
    {
        return ClassRegistry::init('AttributeValue');
    }

    private function rows($sql, array $params = [])
    {
        $flat = [];
        foreach ($this->Attribute->query($sql, $params, false) as $row) {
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
