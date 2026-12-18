<?php
class OrgContributionToplistWidget
{
    public $title = 'Contributor Top List (Orgs)';
    public $category = 'orgs';
    public $render = 'BarChart';
    public $description = 'The top contributors (orgs) in a selected time frame.';
    public $width = 3;
    public $height = 4;
    public $params = [
        'days' => 'How many days back should the list go - for example, setting 7 will only show contributions in the past 7 days. (integer)',
        'month' => 'Who contributed most this month? (boolean)',
        'previous_month' => 'Who contributed most the previous, finished month? (boolean)',
        'year' => 'Which contributed most this year? (boolean)',
        'first_half_year' => 'Which contributed most the first half-year (between Jan and June)? (boolean)',
        'second_half_year' => 'Which contributed most the second half-year (between July and Dec)? (boolean)',
        'start_date' => 'The ISO 8601 date format at which to start',
        'end_date' => 'The ISO 8601 date format at which to end. (Leave empty for today)',
        'filter' => 'A list of filters by organisation meta information (nationality, sector, type, name, uuid, local (- expects a boolean or a list of boolean values)) to include. (dictionary, prepending values with ! uses them as a negation)',
        'limit' => 'Limits the number of displayed tags. Default: 10'
    ];
    public $schema = [
        'filter' => [
            'type' => 'org_meta_filter',
            'help' => 'Filter by organisation meta-data (sector, type, nationality, name, uuid). Each entry may have "!" prefix to negate.',
        ],
    ];
    public $cacheLifetime = null;
    public $autoRefreshDelay = false;
    // Generic widget cache opt-in (DD-20): cache the payload for 1h.
    // User-independent aggregate — handler() never touches $user; counts
    // events grouped by orgc_id across the instance. Config-only key safe.
    public $cache_duration = 3600;
    private $validFilterKeys = [
        'nationality',
        'sector',
        'type',
        'name',
        'uuid'
    ];
    public $placeholder =
'{
    "days": "7d",
    "threshold": 15,
    "filter": {
        "sector": "Financial"
    }
}';
    private $Org = null;
    private $Event = null;


    private function timeConditions($options)
    {
        if (!empty($options['days'])) {
            $condition = strtotime(sprintf("-%s days", $options['days']));
        } else if (!empty($options['month'])) {
            $condition = strtotime('first day of this month 00:00:00', time());
        } else if (!empty($options['previous_month'])) {
            $condition = strtotime('first day of previous month 00:00:00', time());
            $end_condition = strtotime('last day of last month 23:59:59', time());
        } else if (!empty($options['year'])) {
            $condition = strtotime('first day of january this year 00:00:00', time());
        } else if (!empty($options['last_half_year'])) {
            $condition =  strtotime('first day of january this year 00:00:00', time());
            $end_condition =  strtotime('last day of june this year 23:59:59', time());
        } else if (!empty($options['current_half'])) {
            $condition =  strtotime('first day of july this year 00:00:00', time());
            $end_condition = strtotime('last day of december this year 23:59:59', time());
        } else if (!empty($options['start_date'])) {
            $condition = strtotime($options['start_date'], time());
            $end_condition = [];
            if (empty($options['end_date'])) {
                $end_condition = time();
            } else {
                $end_condition = strtotime($options['end_date'], time());
            }
        } else {
            return null;
        }
        $conditions = [];
        if (!empty($condition)) {
            $datetime = new DateTime();
            $datetime->setTimestamp($condition);
            $conditions['Event.timestamp >='] = $datetime->getTimestamp();
        }
        if (!empty($end_condition)) {
            $datetime = new DateTime();
            $datetime->setTimestamp($end_condition);
            $conditions['Event.timestamp <='] = $datetime->getTimestamp();
        }
        return $conditions;
    }


    public function handler($user, $options = array())
    {
        $params = ['conditions' => []];
        if (!empty($options['filter']) && is_array($options['filter'])) {
            foreach ($this->validFilterKeys as $filterKey) {
                if (!empty($options['filter'][$filterKey])) {
                    if (!is_array($options['filter'][$filterKey])) {
                        $options['filter'][$filterKey] = [$options['filter'][$filterKey]];
                    }
                    $tempConditionBucket = [];
                    foreach ($options['filter'][$filterKey] as $value) {
                        if ($value[0] === '!') {
                            $tempConditionBucket['Organisation.' . $filterKey . ' NOT IN'][] = mb_substr($value, 1);
                        } else {
                            $tempConditionBucket['Organisation.' . $filterKey . ' IN'][] = $value;
                        }
                    }
                    if (!empty($tempConditionBucket)) {
                        $params['conditions']['AND'][] = $tempConditionBucket;
                    }
                }
            }
        }
        if (isset($options['filter']['local'])) {
            $params['conditions']['AND']['local'] = $options['filter']['local'];
        }

        $this->Org = ClassRegistry::init('Organisation');
        $org_ids = $this->Org->find('list', [
            'fields' => ['Organisation.id', 'Organisation.name'],
            'conditions' => $params['conditions']
        ]);
        // When a filter is set but matches zero orgs, array_keys($org_ids)
        // is empty and `Event.orgc_id IN ()` blows up as malformed SQL.
        // Sentinel `[-1]` matches nothing cleanly — same pattern
        // TrendingAttributesWidget uses for the equivalent case.
        $orgcIdList = array_keys($org_ids);
        if (empty($orgcIdList)) {
            $orgcIdList = [-1];
        }
        $conditions = [];
        $conditions['AND'][] = ['Event.orgc_id IN' => $orgcIdList];
        $timeConditions = $this->timeConditions($options);
        if ($timeConditions) {
            $conditions['AND'][]['AND'] = $timeConditions;
        }
        $this->Event = ClassRegistry::init('Event');
        $this->Event->virtualFields['frequency'] = 0;
        $orgs = $this->Event->find('all', [
            'recursive' => -1,
            'fields' => ['orgc_id', 'count(Event.orgc_id) as Event__frequency'],
            'group' => ['orgc_id'],
            'conditions' => $conditions,
            'order' => 'count(Event.orgc_id) desc',
            'limit' => empty($options['limit']) ? 10 : $options['limit']
        ]);
        $results = [];
        foreach($orgs as $org) {
            $results[$org_ids[$org['Event']['orgc_id']]] = $org['Event']['frequency'];
        }
        return ['data' => $results];
    }

    /**
     * Naming organisations is this widget's whole purpose, so it is not
     * scoped - it is withdrawn. `handler()` never reads $user: it counts
     * `Event.orgc_id` across the entire events table and maps the ids back
     * to names, so every organisation with any event is named whether or
     * not the caller can see a single one of them. On an instance running
     * `Security.hide_organisation_index_from_users` that is the directory
     * the setting exists to withhold, and `limit` has no upper bound, so
     * one request returns all of it.
     *
     * Refusing rather than filtering is the maintainer's call (2026-08-28):
     * a leaderboard scoped per viewer is no longer the leaderboard. The
     * hook is the right lever for that - `Dashboard::loadAllWidgets` drops
     * the widget from the Add Widget gallery, and `loadWidget` throws for
     * `renderWidget` / `renderWrapper`, so a board that already carries one
     * keeps its layout and simply renders nothing in that cell.
     *
     * Same predicate as the `organisation_index` dynamic check in
     * ACLComponent.php:1171, and as the copies in NewOrgsWidget and
     * OrgsContributorsGeneric. The structural twin
     * UserContributionToplistWidget has carried the equivalent gate
     * (`User::canSeeEmails`) for the identities *it* names all along.
     */
    public function checkPermissions($user)
    {
        if (Configure::read('Security.hide_organisation_index_from_users')) {
            return !empty($user['Role']['perm_sharing_group']);
        }
        return true;
    }
}
