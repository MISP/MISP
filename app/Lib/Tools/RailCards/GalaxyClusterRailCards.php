<?php
App::uses('LazyRailCards', 'Tools/RailCards');

/**
 * Rail cards for a galaxy cluster. $cluster is the output of
 * GalaxyCluster::fetchIfAuthorized($user, $id, 'view', true, true).
 */
class GalaxyClusterRailCards extends LazyRailCards
{
    /** The element keys that read first among a cluster's facts */
    const FACT_KEYS = [
        'synonyms', 'country', 'cfr-suspected-state-sponsor', 'attribution-confidence',
        'cfr-type-of-incident', 'cfr-target-category', 'kill_chain', 'external_id',
    ];

    /**
     * A readable label for an element key: the known ones by name, the rest
     * with their words spaced and their acronyms in capitals.
     *
     * @param string $key
     * @return string
     */
    public static function keyLabel($key)
    {
        $labels = [
            'synonyms' => __('Synonyms'),
            'country' => __('Country'),
            'cfr-suspected-state-sponsor' => __('Suspected sponsor'),
            'attribution-confidence' => __('Attribution confidence'),
            'cfr-type-of-incident' => __('Incident types'),
            'cfr-target-category' => __('Targets'),
            'cfr-suspected-victims' => __('Suspected victims'),
            'kill_chain' => __('Kill chain'),
            'external_id' => __('External ID'),
            'refs' => __('References'),
        ];
        if (isset($labels[$key])) {
            return $labels[$key];
        }
        $acronyms = ['cfr', 'mitre', 'id', 'url', 'uuid', 'cve', 'cwe', 'capec', 'ics', 'apt', 'ttp', 'ip', 'tlp', 'os'];
        $words = preg_split('/[-_\s]+/', (string)$key, -1, PREG_SPLIT_NO_EMPTY);
        foreach ($words as $i => $word) {
            if (in_array(strtolower($word), $acronyms, true)) {
                $words[$i] = strtoupper($word);
            }
        }
        return ucfirst(implode(' ', $words));
    }

    const LATEST_LIMIT = 5;
    const ACTIVITY_MONTHS = 12;
    const ACTIVITY_ROW_CAP = 100000;

    protected function railCardUrl()
    {
        return '/galaxy_clusters/railCard/';
    }

    protected function lazyCards()
    {
        return [
            'cluster-activity' => ['activity', __('Activity'), 'fas fa-chart-column', 'activity'],
        ];
    }

    /**
     * The newest events the user can see that carry the cluster's tag, and
     * how many carry it.
     *
     * @param array $user
     * @param int|null $tagId
     * @return array [rows as RailCard::rows(), int count, string|null newest date]
     */
    private function latestEvents(array $user, $tagId)
    {
        if (empty($tagId)) {
            return [[], 0, null];
        }
        $EventTag = ClassRegistry::init('EventTag');
        $conditions = $EventTag->Event->createEventConditions($user);
        $conditions['AND'][] = ['EventTag.tag_id' => $tagId];
        $eventIds = $EventTag->find('column', [
            'recursive' => -1,
            'contain' => ['Event'],
            'fields' => ['EventTag.event_id'],
            'conditions' => $conditions,
            'order' => ['Event.date' => 'DESC', 'Event.id' => 'DESC'],
            'limit' => self::LATEST_LIMIT,
        ]);
        $rows = [];
        $newest = null;
        if (!empty($eventIds)) {
            $events = $EventTag->Event->find('all', [
                'recursive' => -1,
                'conditions' => ['Event.id' => $eventIds],
                'fields' => ['Event.id', 'Event.info', 'Event.date', 'Event.published'],
                'contain' => ['Orgc' => ['fields' => ['Orgc.id', 'Orgc.name']]],
                'order' => ['Event.date' => 'DESC', 'Event.id' => 'DESC'],
            ]);
            foreach ($events as $event) {
                $newest = $newest ?? $event['Event']['date'];
                $rows[] = [
                    'label' => $event['Event']['info'],
                    'href' => '/events/view/' . $event['Event']['id'],
                    'icon' => 'misp-icon misp-icon-event misp-simple',
                    'meta' => [$event['Orgc']['name'] ?? '', $event['Event']['date']],
                    'badge' => $event['Event']['published']
                        ? null
                        : ['label' => __('Unpublished'), 'tone' => 'muted'],
                ];
            }
        }
        return [$rows, $EventTag->countForTag($tagId, $user), $newest];
    }

    /**
     * Visible events tagged with the cluster, per month of their event date.
     *
     * @param array $user
     * @param array $cluster
     * @return array
     */
    public function activity(array $user, array $cluster)
    {
        $tagId = $cluster['GalaxyCluster']['tag_id'] ?? null;
        $perMonth = [];
        $latest = null;
        $capped = false;
        if (!empty($tagId)) {
            $EventTag = ClassRegistry::init('EventTag');
            $since = (new DateTime('first day of this month'))
                ->modify('-' . (self::ACTIVITY_MONTHS - 1) . ' months')
                ->format('Y-m-d');
            $conditions = $EventTag->Event->createEventConditions($user);
            $conditions['AND'][] = ['EventTag.tag_id' => $tagId, 'Event.date >=' => $since, 'Event.date <=' => date('Y-m-d')];
            $dates = $EventTag->find('column', [
                'recursive' => -1,
                'contain' => ['Event'],
                'fields' => ['Event.date'],
                'conditions' => $conditions,
                'limit' => self::ACTIVITY_ROW_CAP,
            ]);
            $capped = count($dates) >= self::ACTIVITY_ROW_CAP;
            foreach ($dates as $date) {
                $month = substr($date, 0, 7);
                $perMonth[$month] = ($perMonth[$month] ?? 0) + 1;
                if ($latest === null || $date > $latest) {
                    $latest = $date;
                }
            }
        }
        $series = RailCard::series($perMonth, 'month', self::ACTIVITY_MONTHS);
        $recent = array_sum(array_column($series, 'count'));
        list($rows, $count, $newest) = $this->latestEvents($user, $tagId);
        $latest = $latest ?? $newest;
        list(, $title, $icon) = $this->head('cluster-activity');
        $card = RailCard::activity(
            'cluster-activity',
            $title,
            $icon,
            'month',
            $series,
            ['count' => $count, 'label' => __n('event', 'events', $count)],
            $latest === null ? null : RailCard::last(strtotime($latest), __('Latest event')),
            [['label' => __('in the last 12 months'), 'value' => $recent]],
            [
                'empty' => __('No event carries this cluster.'),
                'lazy' => true,
                'note' => $capped ? __('Counted over the first %s events.', self::ACTIVITY_ROW_CAP) : null,
            ]
        );
        return RailCard::records(
            $card,
            $rows,
            $count > count($rows)
                ? ['label' => __n('All %s event', 'All %s events', $count, $count), 'href' => '/events/index/searchtag:' . $tagId]
                : null,
            __('Latest events'),
            'misp-icon misp-icon-event misp-simple'
        );
    }
}
