<?php
App::uses('LazyRailCards', 'Tools/RailCards');
App::uses('DistributionLevel', 'Tools');

/**
 * Rail cards for a sharing group blueprint. $blueprint is
 * ['SharingGroupBlueprint' => [...]] as its view loads it.
 */
class SharingGroupBlueprintRailCards extends LazyRailCards
{
    const CHANGE_LIMIT = 8;

    const TILE_LIMIT = 8;

    protected function railCardUrl()
    {
        return '/sharing_group_blueprints/railCard/';
    }

    protected function lazyCards()
    {
        return [
            'blueprint-pending' => ['list', __('If run now'), 'fas fa-code-compare', 'pending'],
        ];
    }

    /**
     * What running the blueprint would change: the organisations it would
     * add to and remove from its sharing group, worked out the way a run
     * does but without saving anything.
     *
     * @param array $blueprint
     * @return array
     */
    public function pending(array $blueprint)
    {
        $Blueprint = ClassRegistry::init('SharingGroupBlueprint');
        $b = $blueprint['SharingGroupBlueprint'];
        list(, $title, $icon) = $this->head('blueprint-pending');
        try {
            $wanted = $Blueprint->evaluateSharingGroupBlueprint($blueprint, self::ownerUser($b))['orgs'] ?? [];
        } catch (Exception $e) {
            return RailCard::rows('blueprint-pending', $title, $icon, [], null, [
                'empty' => __('Its rules cannot be evaluated: %s', $e->getMessage()),
                'lazy' => true,
            ]);
        }
        $wanted = self::realOrgIds($wanted);
        $existing = [];
        $sgExists = false;
        if (!empty($b['sharing_group_id'])) {
            $sgExists = $Blueprint->SharingGroup->hasAny(['SharingGroup.id' => $b['sharing_group_id']]);
            if (!$sgExists) {
                return RailCard::rows('blueprint-pending', $title, $icon, [], null, [
                    'empty' => __n(
                        'Running it fails: sharing group #%s, which it maintains, no longer exists. Once it is detached, a run creates a new group of %s organisation.',
                        'Running it fails: sharing group #%s, which it maintains, no longer exists. Once it is detached, a run creates a new group of %s organisations.',
                        count($wanted),
                        $b['sharing_group_id'],
                        count($wanted)
                    ),
                    'lazy' => true,
                ]);
            }
            $existing = self::realOrgIds($Blueprint->SharingGroup->SharingGroupOrg->find('column', [
                'conditions' => ['SharingGroupOrg.sharing_group_id' => $b['sharing_group_id']],
                'fields' => ['SharingGroupOrg.org_id'],
            ]));
        }
        $added = array_values(array_diff($wanted, $existing));
        $removed = array_values(array_diff($existing, $wanted));
        $names = ClassRegistry::init('Organisation')->find('list', [
            'conditions' => ['Organisation.id' => array_merge($added, $removed)],
            'fields' => ['Organisation.id', 'Organisation.name'],
        ]);
        $rows = [];
        foreach ([[$added, __('Added'), 'ok'], [$removed, __('Removed'), 'danger']] as list($ids, $label, $tone)) {
            foreach ($ids as $orgId) {
                $rows[] = [
                    'label' => $names[$orgId] ?? __('Organisation #%s', $orgId),
                    'href' => '/organisations/view/' . $orgId,
                    'icon' => 'misp-icon misp-icon-organisation misp-simple',
                    'badge' => ['label' => $label, 'tone' => $tone],
                ];
            }
        }
        $hidden = count($rows) - self::CHANGE_LIMIT;
        return RailCard::rows(
            'blueprint-pending',
            $title,
            $icon,
            $rows,
            $hidden > 0
                ? ['label' => __n('Show %s more change', 'Show %s more changes', $hidden, $hidden), 'fold' => self::CHANGE_LIMIT]
                : null,
            [
                'empty' => __('Running it changes nothing.'),
                'note' => $sgExists
                    ? __('%s to add, %s to remove, %s unchanged.', count($added), count($removed), count(array_intersect($wanted, $existing)))
                    : __n('No sharing group yet: running it creates one with %s organisation.', 'No sharing group yet: running it creates one with %s organisations.', count($wanted), count($wanted)),
                'lazy' => true,
            ]
        );
    }

    /**
     * The sharing group the blueprint keeps (SharingGroupBlueprints/Rail/result),
     * in one of four states: none yet, deleted, hidden from the reader, or
     * live with its members, events, last run and how it stands against the
     * rules.
     *
     * @param array $user
     * @param array $blueprint
     * @return array
     */
    public function result(array $user, array $blueprint)
    {
        $b = $blueprint['SharingGroupBlueprint'];
        $sgId = (int)($b['sharing_group_id'] ?? 0);
        $Blueprint = ClassRegistry::init('SharingGroupBlueprint');
        $SharingGroup = $Blueprint->SharingGroup;
        try {
            $wanted = self::realOrgIds($Blueprint->evaluateSharingGroupBlueprint($blueprint, self::ownerUser($b))['orgs'] ?? []);
        } catch (Exception $e) {
            $wanted = null;
        }
        $data = [
            'state' => 'none',
            'blueprintId' => (int)$b['id'],
            'sgId' => $sgId,
            'canRun' => !empty($user['Role']['perm_sharing_group']),
            'wanted' => $wanted === null ? null : count($wanted),
        ];
        $sg = $sgId ? $SharingGroup->find('first', [
            'recursive' => -1,
            'conditions' => ['SharingGroup.id' => $sgId],
            'fields' => ['SharingGroup.id', 'SharingGroup.name', 'SharingGroup.created'],
        ]) : [];
        if (!$sgId) {
            $data['joining'] = self::tiles($wanted ?? []);
        } elseif (empty($sg)) {
            $data['state'] = 'missing';
        } elseif (!$SharingGroup->checkIfAuthorised($user, $sgId)) {
            $data['state'] = 'hidden';
        } else {
            $existing = self::realOrgIds($SharingGroup->SharingGroupOrg->find('column', [
                'conditions' => ['SharingGroupOrg.sharing_group_id' => $sgId],
                'fields' => ['SharingGroupOrg.org_id'],
            ]));
            $created = strtotime((string)$sg['SharingGroup']['created']) ?: null;
            $data['state'] = 'live';
            $data['sg'] = [
                'id' => $sgId,
                'name' => $sg['SharingGroup']['name'],
                'created' => $created ? ['ts' => $created, 'ago' => RailCard::ago($created)] : null,
            ];
            $data['members'] = self::tiles($existing);
            $data['step'] = $wanted === null ? null : [
                'add' => count(array_diff($wanted, $existing)),
                'remove' => count(array_diff($existing, $wanted)),
            ];
            $data['events'] = $this->events($user, $sgId);
            $data['lastRun'] = self::lastRun($sgId);
        }
        $look = DistributionLevel::get(4);
        return RailCard::element(
            'blueprint-result',
            __('Sharing group'),
            'fas fa-share-nodes',
            'SharingGroupBlueprints/Rail/result',
            $data,
            false,
            ['tint' => ['bg' => DistributionLevel::themed($look, 'bg'), 'fg' => DistributionLevel::themed($look, 'fg')]]
        );
    }

    /**
     * How many organisations, how many of them local, and the first few to
     * draw as tiles.
     *
     * @param array $orgIds
     * @return array ['count', 'local', 'tiles' => [Organisation rows]]
     */
    private static function tiles(array $orgIds)
    {
        if (empty($orgIds)) {
            return ['count' => 0, 'local' => 0, 'tiles' => []];
        }
        $Organisation = ClassRegistry::init('Organisation');
        $local = $Organisation->find('count', [
            'recursive' => -1,
            'conditions' => ['Organisation.id' => $orgIds, 'Organisation.local' => 1],
        ]);
        $tiles = $Organisation->find('all', [
            'recursive' => -1,
            'conditions' => ['Organisation.id' => $orgIds],
            'fields' => ['Organisation.id', 'Organisation.uuid', 'Organisation.name', 'Organisation.local'],
            'order' => ['Organisation.local' => 'DESC', 'Organisation.name' => 'ASC'],
            'limit' => self::TILE_LIMIT,
        ]);
        return [
            'count' => count($orgIds),
            'local' => $local,
            'tiles' => array_column($tiles, 'Organisation'),
        ];
    }

    /**
     * The events shared with the group that the reader sees, and the latest.
     *
     * @param array $user
     * @param int $sgId
     * @return array ['count', 'last' => ['id', 'info', 'ts', 'ago']|null]
     */
    private function events(array $user, $sgId)
    {
        $Event = ClassRegistry::init('Event');
        $conditions = $Event->createEventConditions($user);
        $conditions['AND'][] = ['Event.distribution' => 4, 'Event.sharing_group_id' => $sgId];
        $count = $Event->find('count', ['recursive' => -1, 'conditions' => $conditions]);
        $last = $count ? $Event->find('first', [
            'recursive' => -1,
            'conditions' => $conditions,
            'fields' => ['Event.id', 'Event.info', 'Event.date'],
            'order' => ['Event.date' => 'DESC', 'Event.id' => 'DESC'],
        ]) : [];
        if (empty($last)) {
            return ['count' => $count, 'last' => null];
        }
        $ts = strtotime($last['Event']['date']);
        return [
            'count' => $count,
            'last' => [
                'id' => (int)$last['Event']['id'],
                'info' => $last['Event']['info'],
                'ts' => $ts,
                'ago' => $last['Event']['date'] === date('Y-m-d') ? __('today') : RailCard::ago($ts),
            ],
        ];
    }

    /**
     * When a run last changed the group's members. A run logs only when it
     * changes them, and never moves the group's own modified date.
     *
     * @param int $sgId
     * @return array|null ['ts', 'ago']
     */
    private static function lastRun($sgId)
    {
        $log = ClassRegistry::init('Log')->find('first', [
            'recursive' => -1,
            'conditions' => [
                'Log.model' => 'SharingGroup',
                'Log.model_id' => $sgId,
                'Log.action' => 'execute_blueprint',
            ],
            'fields' => ['Log.created'],
            'order' => ['Log.id' => 'DESC'],
        ]);
        $ts = empty($log) ? false : strtotime((string)$log['Log']['created']);
        return $ts ? ['ts' => $ts, 'ago' => RailCard::ago($ts)] : null;
    }

    /**
     * The blueprint's owner organisation as a plain user, the way a run
     * evaluates its rules.
     *
     * @param array $b
     * @return array
     */
    private static function ownerUser(array $b)
    {
        return [
            'Role' => ['perm_site_admin' => false],
            'org_id' => $b['org_id'],
            'id' => 1,
        ];
    }

    /**
     * The evaluator stands -1 in for a filter that matched nothing, and a run
     * saves it as a member: it is no organisation.
     *
     * @param array $ids
     * @return array
     */
    private static function realOrgIds(array $ids)
    {
        return array_values(array_unique(array_filter(array_map('intval', $ids), function ($id) {
            return $id > 0;
        })));
    }
}
