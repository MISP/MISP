<?php
App::uses('LazyRailCards', 'Tools/RailCards');

/**
 * Rail cards for a sharing group. $sg is SharingGroupsController::view's
 * find, with SharingGroupOrg and SharingGroupServer only when the viewer
 * may see the members.
 */
class SharingGroupRailCards extends LazyRailCards
{
    const COUNT_CAP = 100000;
    const ACTIVITY_MONTHS = 12;

    protected function railCardUrl()
    {
        return '/sharing_groups/railCard/';
    }

    protected function lazyCards()
    {
        return [
            'sg-inventory' => ['activity', __('What travels through it'), 'fas fa-boxes-stacked', 'inventory'],
        ];
    }

    /**
     * The events, attributes, objects, reports and galaxy clusters the user
     * can see that reach this sharing group: distributed to it, or inheriting
     * it from an event or object that is. The events lead, with their months
     * and the latest one (SharingGroups/Rail/travels).
     *
     * Each way in is its own statement on an indexed sharing_group_id; one OR
     * across the tables would leave nothing to drive the query.
     *
     * @param array $user
     * @param int $sgId
     * @return array
     */
    public function inventory(array $user, $sgId)
    {
        $Event = ClassRegistry::init('Event');
        $Attribute = ClassRegistry::init('MispAttribute');
        $Object = ClassRegistry::init('MispObject');
        $Report = ClassRegistry::init('EventReport');
        $Cluster = ClassRegistry::init('GalaxyCluster');
        $inEvent = ['Event' => ['fields' => ['Event.id']]];
        $eventInGroup = ['Event.distribution' => 4, 'Event.sharing_group_id' => $sgId];
        $own = function ($alias) use ($sgId) {
            return ["$alias.distribution" => 4, "$alias.sharing_group_id" => $sgId];
        };
        $kinds = [
            'events' => [$Event, __('Events'), 'event', 'misp-icon misp-icon-event misp-simple',
                $Event->createEventConditions($user), [], [
                    $own('Event'),
                ]],
            'attributes' => [$Attribute, __('Attributes'), 'attribute', 'misp-icon misp-icon-attribute misp-simple',
                $Attribute->buildConditions($user), $inEvent + ['Object' => ['fields' => ['Object.id']]], [
                    $own('Attribute') + ['Attribute.deleted' => 0],
                    $eventInGroup + [
                        'Attribute.distribution' => 5,
                        'Attribute.deleted' => 0,
                        'OR' => ['Attribute.object_id' => 0, 'Object.distribution' => 5],
                    ],
                    $own('Object') + ['Attribute.distribution' => 5, 'Attribute.deleted' => 0],
                ]],
            'objects' => [$Object, __('Objects'), 'object', 'misp-icon misp-icon-object misp-simple',
                $Object->buildConditions($user), $inEvent, [
                    $own('Object') + ['Object.deleted' => 0],
                    $eventInGroup + ['Object.distribution' => 5, 'Object.deleted' => 0],
                ]],
            'reports' => [$Report, __('Reports'), 'report', 'misp-icon misp-icon-report misp-simple',
                $Report->buildACLConditions($user), $inEvent, [
                    $own('EventReport') + ['EventReport.deleted' => 0],
                    $eventInGroup + ['EventReport.distribution' => 5, 'EventReport.deleted' => 0],
                ]],
            'clusters' => [$Cluster, __('Galaxy clusters'), 'galaxy', 'misp-icon misp-icon-galaxy misp-simple',
                $Cluster->buildConditions($user), [], [
                    $own('GalaxyCluster') + ['GalaxyCluster.deleted' => 0],
                ]],
        ];
        $groups = [];
        $capped = false;
        foreach ($kinds as $key => list($model, $label, $colour, $icon, $acl, $contain, $scopes)) {
            $count = 0;
            foreach ($scopes as $scope) {
                if ($count >= self::COUNT_CAP) {
                    $capped = true;
                    break;
                }
                if (!empty($acl)) {
                    $scope['AND'][] = $acl;
                }
                list($found, $hitCap) = RailCard::countUpTo($model, [
                    'recursive' => -1,
                    'conditions' => $scope,
                    'contain' => $contain,
                ], self::COUNT_CAP - $count);
                $count += $found;
                $capped = $capped || $hitCap;
            }
            $groups[$key] = [
                'key' => $key,
                'label' => $label,
                'icon' => $icon,
                'color' => $colour,
                'count' => $count,
            ];
        }
        $events = $groups['events']['count'];
        unset($groups['events']);
        $total = $events + array_sum(array_column($groups, 'count'));
        list(, $title, $icon) = $this->head('sg-inventory');
        return RailCard::element(
            'sg-inventory',
            $title,
            $icon,
            'SharingGroups/Rail/travels',
            [
                'events' => $events,
                'series' => $events ? $this->eventMonths($user, $sgId) : [],
                'last' => $events ? $this->lastEvent($user, $sgId) : null,
                'kinds' => array_values($groups),
            ],
            $total === 0,
            [
                'link' => ['label' => __('Events'), 'href' => '/events/index/searchsharinggroup:' . $sgId],
                'empty' => __('Nothing is distributed to this sharing group yet.'),
                'note' => $capped ? __('Counted up to %s per kind.', number_format(self::COUNT_CAP)) : null,
                'lazy' => true,
            ]
        );
    }

    /**
     * The group's events the user can see, per month of their event date.
     *
     * @param array $user
     * @param int $sgId
     * @return array RailCard::series()
     */
    private function eventMonths(array $user, $sgId)
    {
        $since = (new DateTime('first day of this month'))
            ->modify('-' . (self::ACTIVITY_MONTHS - 1) . ' months')
            ->format('Y-m-d');
        $days = ClassRegistry::init('Event')->find('all', [
            'recursive' => -1,
            'conditions' => $this->eventConditions($user, $sgId, [
                'Event.date >=' => $since,
                'Event.date <=' => date('Y-m-d'),
            ]),
            'fields' => ['Event.date', 'COUNT(Event.id) AS event_count'],
            'group' => ['Event.date'],
        ]);
        $perMonth = [];
        foreach ($days as $day) {
            $month = substr($day['Event']['date'], 0, 7);
            $perMonth[$month] = ($perMonth[$month] ?? 0) + (int)$day[0]['event_count'];
        }
        return RailCard::series($perMonth, 'month', self::ACTIVITY_MONTHS);
    }

    /**
     * The group's latest event the user can see, by event date, and the
     * organisation that created it.
     *
     * @param array $user
     * @param int $sgId
     * @return array|null ['ts', 'ago', 'org' => [id, name, uuid]]
     */
    private function lastEvent(array $user, $sgId)
    {
        $event = ClassRegistry::init('Event')->find('first', [
            'recursive' => -1,
            'conditions' => $this->eventConditions($user, $sgId),
            'fields' => ['Event.id', 'Event.date'],
            'contain' => ['Orgc' => ['fields' => ['Orgc.id', 'Orgc.name', 'Orgc.uuid']]],
            'order' => ['Event.date' => 'DESC', 'Event.id' => 'DESC'],
        ]);
        if (empty($event)) {
            return null;
        }
        $ts = strtotime($event['Event']['date']);
        return [
            'ts' => $ts,
            'ago' => $event['Event']['date'] === date('Y-m-d') ? __('today') : RailCard::ago($ts),
            'org' => $event['Orgc'] ?? [],
        ];
    }

    /**
     * @param array $user
     * @param int $sgId
     * @param array $extra
     * @return array
     */
    private function eventConditions(array $user, $sgId, array $extra = [])
    {
        $conditions = ['AND' => [['Event.distribution' => 4, 'Event.sharing_group_id' => $sgId] + $extra]];
        $acl = ClassRegistry::init('Event')->createEventConditions($user);
        if (!empty($acl)) {
            $conditions['AND'][] = $acl;
        }
        return $conditions;
    }

    /**
     * Who the group reaches, drawn as rings (SharingGroups/Rail/reach): this
     * instance, its local members, its remote members, the other instances;
     * with the members, countries and sectors listed under them. When the
     * viewer may not see the members, only how many there are.
     *
     * @param array $sg
     * @param array $facts SharingGroupsController::__memberFacts()
     * @param array $instances SharingGroupsController::__instances()
     * @param int $readerOrgId
     * @return array
     */
    public function reach(array $sg, array $facts, array $instances, $readerOrgId)
    {
        if (!isset($sg['SharingGroupOrg'])) {
            $count = (int)($sg['SharingGroup']['org_count'] ?? 0);
            return RailCard::usage(
                'sg-reach',
                __('Reach'),
                'misp-icon misp-icon-organisation misp-simple',
                ['count' => $count, 'label' => __n('member organisation', 'member organisations', $count)],
                [],
                null,
                ['empty' => __('No organisation is a member yet.')]
            );
        }
        $ownerId = (int)($sg['Organisation']['id'] ?? $sg['SharingGroup']['org_id'] ?? 0);
        $members = [];
        foreach ($sg['SharingGroupOrg'] as $member) {
            $org = $member['Organisation'] ?? [];
            $id = (int)($org['id'] ?? $member['org_id'] ?? 0);
            if (!$id || isset($members[$id])) {
                continue;
            }
            $profile = $facts['orgs'][$id] ?? [];
            $members[$id] = [
                'id' => $id,
                'name' => (string)($org['name'] ?? ''),
                'uuid' => (string)($org['uuid'] ?? ''),
                'local' => !empty($org['local']),
                'extend' => !empty($member['extend']),
                'owner' => $id === $ownerId,
                'you' => $id === (int)$readerOrgId,
                'country' => (string)($profile['nationality'] ?? ''),
                'country_code' => $profile['country_code'] ?? null,
                'sector' => (string)($profile['sector'] ?? ''),
                'users' => $profile['user_count'] ?? null,
            ];
        }
        uasort($members, function ($a, $b) {
            return $b['local'] - $a['local'] ?: strnatcasecmp($a['name'], $b['name']);
        });
        $members = array_values($members);
        $local = array_values(array_filter($members, function ($m) {
            return $m['local'];
        }));
        $remote = array_values(array_filter($members, function ($m) {
            return !$m['local'];
        }));

        $tally = function ($field) use ($members) {
            $counts = [];
            foreach ($members as $m) {
                $counts[$m[$field]] = ($counts[$m[$field]] ?? 0) + 1;
            }
            $unset = $counts[''] ?? 0;
            unset($counts['']);
            arsort($counts);
            return ['counts' => $counts, 'unset' => $unset];
        };
        $codes = [];
        foreach ($members as $m) {
            if ($m['country'] !== '' && !empty($m['country_code'])) {
                $codes[$m['country']] = $m['country_code'];
            }
        }

        return RailCard::element(
            'sg-reach',
            __('Reach'),
            'fas fa-bullseye',
            'SharingGroups/Rail/reach',
            [
                'members' => $members,
                'local' => $local,
                'remote' => $remote,
                'users' => empty($facts['users']) ? null : array_sum(array_column($local, 'users')),
                'remoteCountries' => count(array_unique(array_filter(array_column($remote, 'country'), 'strlen'))),
                'countries' => $tally('country') + ['codes' => $codes],
                'sectors' => $tally('sector'),
                'instances' => $instances,
                'roaming' => !empty($sg['SharingGroup']['roaming']),
            ],
            empty($members),
            [
                'empty' => __('No organisation is a member yet.'),
                'aside' => __n('%s organisation', '%s organisations', count($members), count($members)),
            ]
        );
    }

    /**
     * The blueprint that regenerates this group, for the people who could
     * edit the group by hand. Null when no blueprint owns it.
     *
     * @param array $user
     * @param array $sg
     * @param bool $mayView whether the viewer may open the blueprint
     * @return array|null
     */
    public function blueprint(array $user, array $sg, $mayView)
    {
        $blueprint = ClassRegistry::init('SharingGroupBlueprint')->find('first', [
            'recursive' => -1,
            'conditions' => ['SharingGroupBlueprint.sharing_group_id' => $sg['SharingGroup']['id']],
            'fields' => ['id', 'name', 'org_id', 'timestamp'],
            'contain' => ['Organisation' => ['fields' => ['Organisation.name']]],
        ]);
        if (empty($blueprint)) {
            return null;
        }
        $b = $blueprint['SharingGroupBlueprint'];
        $mayView = $mayView && ($user['Role']['perm_site_admin'] || (int)$b['org_id'] === (int)$user['org_id']);
        $items = [
            ['label' => __('Owner'), 'value' => $blueprint['Organisation']['name'] ?? __('Unknown')],
        ];
        if (!empty($b['timestamp'])) {
            $items[] = ['label' => __('Rules saved'), 'value' => RailCard::ago((int)$b['timestamp'])];
        }
        return RailCard::status(
            'sg-blueprint',
            __('Managed by a blueprint'),
            'fas fa-wand-magic-sparkles',
            'info',
            __('Blueprint "%s" sets the members. Running it overwrites any change made by hand.', $b['name']),
            $items,
            $mayView ? ['label' => __('Open blueprint'), 'href' => '/sharing_group_blueprints/view/' . $b['id'], 'method' => 'get'] : null
        );
    }
}
