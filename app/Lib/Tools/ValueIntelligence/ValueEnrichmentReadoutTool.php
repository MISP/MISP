<?php
App::uses('ValueEnrichmentTool', 'Tools/ValueIntelligence');
App::uses('ValueFindingsTool', 'Tools/ValueIntelligence');

/**
 * What the Enrichment tab's Summary says before its widgets: which modules
 * answered and which failed, whether the sources agree, what the answers did
 * to the Assessment, the shape of the resolutions, and a few plain readings.
 *
 * A pure function of what the tab already read: no model, no query. Every
 * sentence is built here, so a layout only places them.
 */
class ValueEnrichmentReadoutTool
{
    /** A module's own error message is cut to this many characters. */
    const MESSAGE_CUT = 80;

    /** The top domain is named when it holds this share of a record type. */
    const TOP_SHARE = 0.25;

    /** ...and at least this many of its names. */
    const TOP_MIN = 5;

    const READINGS_MAX = 3;

    /** Quiet: the topic's last date is more than this before the ask. */
    const QUIET_AFTER_DAYS = 7;

    const FAILED = array('error', 'timeout', 'refused', 'unreachable');

    const VERDICT_SHAPES = array('reputation', 'file-verdict', 'known-good');

    /**
     * @param array $in `modules` (catalogue rows carrying `stored`), `runs`
     *     (stored runs, every state), `shapes` (Summary's drawn shapes,
     *     each with `topic`), `agreement` (shape => from
     *     `ValueRendererTool::agreementFor`), `ranked` (the profile's shape
     *     ids), `known` (every shape id a renderer draws), `all` (from
     *     `ValueFindingsTool::all`), `timeline` (its payload), `counted`
     *     (Assessment lines, or null), `suffixes` (a suffix set, or null),
     *     `now`
     * @return array `head`, `agreement`, `counted`, `shape` (its `parts`
     *     marked where a reading says them), `readings`
     */
    public static function build(array $in)
    {
        $in += array(
            'modules' => array(), 'runs' => array(), 'shapes' => array(),
            'agreement' => array(), 'ranked' => array(), 'known' => array(),
            'all' => array('topics' => array(), 'rows' => array()),
            'timeline' => array(), 'counted' => null, 'suffixes' => null,
            'now' => time(),
        );
        $drawn = array();
        foreach ($in['shapes'] as $shape) {
            $drawn[$shape['shape']] = $shape;
        }
        $agreement = array();
        foreach ($in['agreement'] as $id => $one) {
            if ($one !== null && isset($drawn[$id])) {
                $agreement[$id] = $one;
            }
        }
        $shape = self::shapeLine($in['all'], $in['suffixes']);
        $readings = self::readings(
            $drawn,
            $agreement,
            $shape,
            $in['all'],
            $in['timeline']
        );
        if ($shape !== null) {
            $shape['parts'] = self::shapeParts(
                $shape,
                in_array($shape['topic'], array_column($readings, 'topic'),
                    true)
            );
        }
        return array(
            'head' => self::head($in, $drawn),
            'agreement' => $agreement,
            'counted' => $in['counted'],
            'shape' => $shape,
            'readings' => $readings,
        );
    }

    /**
     * The registrable domain of a host name: the label left of its longest
     * public suffix, or its last two labels with no suffix list.
     *
     * @param string $host
     * @param array|null $suffixes suffix => true
     * @return string|null Null for a name that is itself a suffix
     */
    public static function registrable($host, $suffixes)
    {
        $labels = explode('.', strtolower(rtrim($host, '.')));
        $count = count($labels);
        if ($count < 2) {
            return null;
        }
        if ($suffixes === null) {
            return implode('.', array_slice($labels, -2));
        }
        for ($i = 0; $i < $count; $i++) {
            if (isset($suffixes[implode('.', array_slice($labels, $i))])) {
                return $i === 0
                    ? null
                    : implode('.', array_slice($labels, $i - 1));
            }
        }
        return implode('.', array_slice($labels, -2));
    }

    /**
     * @param string $value
     * @return bool
     */
    public static function isHostName($value)
    {
        if (strlen($value) > 253 || filter_var($value, FILTER_VALIDATE_IP)) {
            return false;
        }
        return (bool)preg_match(
            '/^(?:[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?\.)+'
                . '[a-z][a-z0-9-]{0,62}\.?$/i',
            $value
        );
    }

    /**
     * @param array $in
     * @param array $drawn shape id => shape
     * @return array
     */
    private static function head(array $in, array $drawn)
    {
        $messages = array();
        foreach ($in['runs'] as $run) {
            if (is_array($run) && !empty($run['module'])) {
                $messages[$run['module']] = $run['message'] ?? null;
            }
        }
        $now = (int)$in['now'];
        $out = array(
            'listed' => count($in['modules']),
            'never' => 0,
            'answered' => array(),
            'silent' => array(),
            'failed' => array(),
            'unanswered' => array(),
        );
        foreach ($in['modules'] as $row) {
            $stored = $row['stored'] ?? null;
            if ($stored === null) {
                $out['never']++;
                continue;
            }
            if (empty($stored['held'])) {
                continue;
            }
            $one = array(
                'module' => $row['name'],
                'at' => $now - (int)$stored['age'],
            );
            if ($stored['state'] === 'ok') {
                $out['answered'][] = $one;
            } elseif ($stored['state'] === 'silent') {
                $out['silent'][] = $one;
            } elseif (in_array($stored['state'], self::FAILED, true)) {
                $message = self::cut($messages[$row['name']] ?? null);
                $out['failed'][] = array(
                    'module' => $row['name'],
                    'state' => $stored['state'],
                    'word' => ValueEnrichmentTool::storedLook(
                        $stored['state']
                    )['label'],
                ) + ($message === null ? array() : array(
                    'message' => $message,
                )) + array('at' => $one['at']);
            }
        }
        $known = array_flip($in['known']);
        foreach (array_unique($in['ranked']) as $id) {
            if (!isset($drawn[$id]) && isset($known[$id])) {
                $out['unanswered'][] = array(
                    'shape' => $id,
                    'label' => self::shapeLabel($id),
                );
            }
        }
        return $out;
    }

    /**
     * @param string|null $message
     * @return string|null
     */
    private static function cut($message)
    {
        if (!is_string($message)) {
            return null;
        }
        $message = trim(preg_replace('/\s+/u', ' ', $message));
        if ($message === '') {
            return null;
        }
        if (!preg_match('/^.{' . self::MESSAGE_CUT . '}./us', $message)) {
            return $message;
        }
        preg_match('/^.{0,' . (self::MESSAGE_CUT - 1) . '}/us', $message, $cut);
        return rtrim($cut[0]) . '…';
    }

    /**
     * Record types and registrable domains over the resolution topic's
     * rows.
     *
     * @param array $all
     * @param array|null $suffixes
     * @return array|null
     */
    private static function shapeLine(array $all, $suffixes)
    {
        $topic = null;
        foreach ($all['topics'] as $one) {
            if ($one['kind'] === ValueFindingsTool::TOPIC_SHAPE
                && $one['name'] === 'resolution-timeline'
            ) {
                $topic = $one;
                break;
            }
        }
        if ($topic === null) {
            return null;
        }
        $types = array();
        $names = array();
        $domains = array();
        $addresses = array();
        $reverse = array();
        $records = 0;
        foreach ($all['rows'] as $row) {
            if ($row['topic'] !== $topic['id']) {
                continue;
            }
            $records++;
            $record = $row['record'] ?? ($row['template'] ?? null);
            $record = $record === null ? '—' : (string)$record;
            $types[$record] = ($types[$record] ?? 0) + 1;
            $key = (string)($row['key']['value'] ?? '');
            if (filter_var($key, FILTER_VALIDATE_IP)) {
                $addresses[$key] = true;
                continue;
            }
            if (!self::isHostName($key) || preg_match('/\.arpa\.?$/i', $key)) {
                continue;
            }
            if ($record === 'PTR') {
                $reverse[strtolower(rtrim($key, '.'))] = true;
                continue;
            }
            $domain = self::registrable($key, $suffixes);
            if ($domain === null) {
                continue;
            }
            $domains[$domain] = true;
            $names[$record][$domain] = ($names[$record][$domain] ?? 0) + 1;
        }
        if ($records === 0) {
            return null;
        }
        arsort($types);
        $top = null;
        foreach ($names as $record => $counts) {
            $of = $types[$record];
            arsort($counts);
            $n = reset($counts);
            if ($n < self::TOP_MIN || $n < self::TOP_SHARE * $of) {
                continue;
            }
            if ($top === null || $n > $top['n']) {
                $top = array(
                    'domain' => (string)key($counts),
                    'n' => $n,
                    'of' => $of,
                    'record' => (string)$record,
                );
            }
        }
        $typeList = array();
        foreach ($types as $record => $n) {
            $typeList[] = array('record' => (string)$record, 'n' => $n);
        }
        $out = array(
            'topic' => $topic['id'],
            'records' => $records,
            'domains' => count($domains),
            'addresses' => count($addresses),
            'reverse' => array_map('strval', array_keys($reverse)),
            'types' => $typeList,
            'top' => $top,
        );
        if ($suffixes === null && !empty($domains)) {
            $out['approx'] = true;
            $out['approx_note'] = __('Domains are read as their last two'
                . ' labels: the Public Suffix List warninglist is not'
                . ' enabled on this instance.');
        }
        $out['line'] = self::shapeSentence($out);
        return $out;
    }

    /**
     * @param array $shape
     * @return string
     */
    private static function shapeSentence(array $shape)
    {
        return implode('; ', array_column(
            self::shapeParts($shape, false),
            'text'
        ));
    }

    /**
     * The shape line in parts, each marked when the resolutions reading
     * already says it.
     *
     * @param array $shape
     * @param bool $read Whether the resolutions reading is shown
     * @return array [`kind` (count, types, top, approx), `text`, `said`]
     */
    private static function shapeParts(array $shape, $read)
    {
        $count = $shape['domains'] > 0
            ? sprintf(
                __n('%1$s record over %2$s domain',
                    '%1$s records over %2$s domains', $shape['records']),
                number_format($shape['records']),
                number_format($shape['domains'])
            )
            : sprintf(
                __n('%s record', '%s records', $shape['records']),
                number_format($shape['records'])
            );
        $parts = array(array(
            'kind' => 'count',
            'text' => $count,
            // The resolutions reading counts unless it names only PTRs.
            'said' => $read && ($shape['domains'] > 0
                || $shape['addresses'] > 0
                || count($shape['reverse']) !== $shape['records']),
        ));
        if (count($shape['types']) > 1) {
            $types = array();
            foreach ($shape['types'] as $type) {
                $types[] = $type['record'] . ' ' . number_format($type['n']);
            }
            $parts[] = array(
                'kind' => 'types',
                'text' => implode(' · ', $types),
                'said' => false,
            );
        }
        if ($shape['top'] !== null) {
            $parts[] = array(
                'kind' => 'top',
                'text' => self::topPhrase($shape['top']),
                'said' => $read,
            );
        }
        if (!empty($shape['approx'])) {
            $parts[] = array(
                'kind' => 'approx',
                'text' => __('domains approximate'),
                'said' => false,
            );
        }
        return $parts;
    }

    /**
     * @param array $top
     * @return string
     */
    private static function topPhrase(array $top)
    {
        if ($top['n'] === $top['of']) {
            return sprintf(
                __('all %1$s %2$s records under %3$s'),
                number_format($top['of']),
                $top['record'],
                $top['domain']
            );
        }
        return sprintf(
            __('%1$s of the %2$s %3$s records under %4$s'),
            number_format($top['n']),
            number_format($top['of']),
            $top['record'],
            $top['domain']
        );
    }

    /**
     * At most three sentences, one per rule whose facts exist, in the
     * topics' order.
     *
     * @param array $drawn
     * @param array $agreement
     * @param array|null $shape
     * @param array $all
     * @param array $timeline
     * @return array [`text`, `sources`, `topic`, `shapes` (the widgets
     *     it speaks for)]
     */
    private static function readings(array $drawn, array $agreement,
        $shape, array $all, array $timeline
    ) {
        $order = array();
        foreach ($all['topics'] as $i => $topic) {
            $order[$topic['id']] = $i;
        }
        $out = array();
        foreach (array(
            self::whoAndWhere($drawn, $agreement),
            self::names($drawn, $shape, $all, $timeline),
            self::registration($drawn, $agreement),
            self::verdicts($drawn, $agreement),
        ) as $one) {
            if ($one !== null) {
                $out[] = $one;
            }
        }
        usort($out, function ($a, $b) use ($order) {
            return ($order[$a['topic']] ?? PHP_INT_MAX)
                <=> ($order[$b['topic']] ?? PHP_INT_MAX);
        });
        return array_slice($out, 0, self::READINGS_MAX);
    }

    /**
     * @param array $drawn
     * @param array $agreement
     * @return array|null
     */
    private static function whoAndWhere(array $drawn, array $agreement)
    {
        $network = $agreement['network-ownership'] ?? null;
        $country = $agreement['geolocation'] ?? null;
        if ($network === null && $country === null) {
            return null;
        }
        $parts = array();
        $sources = array();
        $topic = null;
        $shapes = array();
        foreach (array('network-ownership', 'geolocation') as $id) {
            if (!isset($agreement[$id])) {
                continue;
            }
            $topic = $topic ?? $drawn[$id]['topic'];
            $shapes[] = $id;
            $sources = array_merge($sources, $drawn[$id]['modules']);
        }
        if ($network !== null) {
            $parts[] = $network['state'] === 'split'
                ? sprintf(
                    __('the sources name different networks: %s'),
                    self::splitList($network)
                )
                : sprintf(
                    __('announced by %s'),
                    $network['values'][0]['label']
                );
        }
        if ($country !== null) {
            $parts[] = $country['state'] === 'split'
                ? sprintf(
                    __('the sources place it in different countries: %s'),
                    self::splitList($country)
                )
                : sprintf(
                    __('located in %s'),
                    $country['values'][0]['label']
                );
        }
        return array(
            'text' => self::sentence(implode(
                $network !== null && $network['state'] === 'split'
                    ? '; ' : ', ',
                $parts
            )),
            'sources' => array_values(array_unique($sources)),
            'topic' => $topic,
            'shapes' => $shapes,
        );
    }

    /**
     * @param array $drawn
     * @param array|null $shape
     * @param array $all
     * @param array $timeline
     * @return array|null
     */
    private static function names(array $drawn, $shape, array $all,
        array $timeline
    ) {
        if ($shape === null || !isset($drawn['resolution-timeline'])) {
            return null;
        }
        $parts = array();
        $reverse = $shape['reverse'];
        $onlyReverse = count($reverse) === $shape['records'];
        if ($shape['domains'] > 0) {
            $parts[] = sprintf(
                __n('%1$s record over %2$s domain names it',
                    '%1$s records over %2$s domains name it',
                    $shape['records']),
                number_format($shape['records']),
                number_format($shape['domains'])
            );
        } elseif ($shape['addresses'] > 0) {
            $parts[] = sprintf(
                __n('resolved to %s address', 'resolved to %s addresses',
                    $shape['addresses']),
                number_format($shape['addresses'])
            );
        } elseif (!$onlyReverse) {
            $parts[] = sprintf(
                __n('%s record came back', '%s records came back',
                    $shape['records']),
                number_format($shape['records'])
            );
        }
        if ($shape['top'] !== null) {
            $parts[] = self::topPhrase($shape['top']);
        }
        if (!empty($reverse) && count($reverse) <= 3) {
            $parts[] = sprintf(
                __n('reverse name %s', 'reverse names %s', count($reverse)),
                implode(', ', $reverse)
            );
        }
        $lane = null;
        foreach ((array)($timeline['lanes'] ?? array()) as $one) {
            if ($one['topic'] === $shape['topic']) {
                $lane = $one;
                break;
            }
        }
        $quiet = $lane === null ? null : self::quiet($lane, $all, $timeline);
        if ($lane !== null && $lane['current'] > 0) {
            $parts[] = sprintf(
                __n('%s still current when asked',
                    '%s still current when asked', $lane['current']),
                number_format($lane['current'])
            );
        } elseif ($quiet !== null) {
            $parts[] = sprintf(
                __n('the last was seen %s day before it was asked',
                    'the last was seen %s days before it was asked', $quiet),
                number_format($quiet)
            );
        }
        return array(
            'text' => self::sentence(implode('; ', $parts)),
            'sources' => $drawn['resolution-timeline']['modules'],
            'topic' => $shape['topic'],
            'shapes' => array('resolution-timeline'),
        );
    }

    /**
     * Days between the lane's last date and the latest time one of its
     * modules was asked, past a week, as the timeline draws the gap.
     *
     * @param array $lane
     * @param array $all
     * @param array $timeline
     * @return int|null
     */
    private static function quiet(array $lane, array $all, array $timeline)
    {
        if (empty($lane['spans']) || !isset($lane['to'])) {
            return null;
        }
        $modules = array();
        foreach ($all['topics'] as $topic) {
            if ($topic['id'] === $lane['topic']) {
                $modules = array_flip($topic['modules']);
            }
        }
        $asked = null;
        foreach ((array)($timeline['asked'] ?? array()) as $mark) {
            if ($mark['state'] === 'ok' && isset($modules[$mark['module']])) {
                $asked = max($asked ?? 0, (int)$mark['at']);
            }
        }
        $gap = $asked === null ? 0 : $asked - (int)$lane['to'];
        if ($gap <= self::QUIET_AFTER_DAYS * 86400) {
            return null;
        }
        return (int)round($gap / 86400);
    }

    /**
     * @param array $drawn
     * @param array $agreement
     * @return array|null
     */
    private static function registration(array $drawn, array $agreement)
    {
        $created = $agreement['registration'] ?? null;
        if ($created === null) {
            return null;
        }
        $shape = $drawn['registration'];
        if ($created['state'] === 'split') {
            $text = sprintf(
                __('The sources give different creation dates: %s'),
                self::splitList($created)
            );
        } else {
            $text = sprintf(
                __('Registered %s'),
                $created['values'][0]['label']
            );
            $reading = null;
            foreach ($shape['data']['records'] ?? array() as $record) {
                if (!empty($record['reading'])) {
                    $reading = $record['reading'];
                    break;
                }
            }
            if ($reading !== null && !empty($reading['reregistered'])) {
                $text .= ', ' . sprintf(
                    __('after MISP first saw it on %s: a later registration'
                        . ' than the one reported'),
                    date('Y-m-d', $reading['first_report'])
                );
            } elseif ($reading !== null && $reading['age_days'] !== null) {
                $text .= ', ' . sprintf(
                    __n('%s day before MISP first saw it',
                        '%s days before MISP first saw it',
                        $reading['age_days']),
                    number_format($reading['age_days'])
                );
            }
        }
        return array(
            'text' => self::sentence($text),
            'sources' => $shape['modules'],
            'topic' => $shape['topic'],
            'shapes' => array('registration'),
        );
    }

    /**
     * @param array $drawn
     * @param array $agreement
     * @return array|null
     */
    private static function verdicts(array $drawn, array $agreement)
    {
        $said = array();
        $sources = array();
        $topic = null;
        $split = false;
        $shapes = array();
        foreach (self::VERDICT_SHAPES as $id) {
            if (!isset($agreement[$id])) {
                continue;
            }
            $topic = $topic ?? $drawn[$id]['topic'];
            $shapes[] = $id;
            $split = $split || $agreement[$id]['state'] === 'split';
            foreach ($agreement[$id]['values'] as $value) {
                $said[] = $value;
                $sources = array_merge($sources, $value['modules']);
            }
        }
        if (empty($said)) {
            return null;
        }
        $parts = array();
        foreach ($said as $value) {
            $parts[] = sprintf(
                $split ? __('%1$s (%2$s)') : __('%1$s by %2$s'),
                $value['label'],
                implode(', ', $value['modules'])
            );
        }
        return array(
            'text' => self::sentence(sprintf(
                $split ? __('the sources disagree: %s') : __('read as %s'),
                implode(', ', $parts)
            )),
            'sources' => array_values(array_unique($sources)),
            'topic' => $topic,
            'shapes' => $shapes,
        );
    }

    /**
     * @param array $agreement
     * @return string
     */
    private static function splitList(array $agreement)
    {
        $out = array();
        foreach ($agreement['values'] as $value) {
            $out[] = sprintf(
                __('%1$s (%2$s)'),
                $value['label'],
                implode(', ', $value['modules'])
            );
        }
        return implode(', ', $out);
    }

    /**
     * @param string $text
     * @return string
     */
    private static function sentence($text)
    {
        return ucfirst($text) . '.';
    }

    /**
     * The name a widget's head gives its shape.
     *
     * @param string $id
     * @return string
     */
    public static function shapeLabel($id)
    {
        return ucfirst(str_replace('-', ' ', $id));
    }
}
