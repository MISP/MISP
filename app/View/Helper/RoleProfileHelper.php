<?php
App::uses('AppHelper', 'View/Helper');

/**
 * The pieces the roles index draws in both its card (Roles/index_card) and
 * its table (the role_* index fields): the states a role carries, its access
 * to events, its permission flags by family and its limits. Styled by
 * roles-index.css (.rlk-*).
 */
class RoleProfileHelper extends AppHelper
{
    /**
     * Flags in no family land in a last one, so that a new flag still shows.
     *
     * @param array $permFlags Role::permFlags
     * @return array key => label, icon, title, flags
     */
    public function families(array $permFlags)
    {
        $families = [
            'access' => [
                'label' => __('Access'),
                'icon' => 'fas fa-user-shield',
                'title' => __('Administration, audit, API and sign-in'),
                'flags' => ['perm_admin', 'perm_audit', 'perm_auth', 'perm_skip_otp', 'perm_server_sign'],
            ],
            'sync' => [
                'label' => __('Sync'),
                'icon' => 'fas fa-arrows-rotate',
                'title' => __('Synchronisation with other instances'),
                'flags' => ['perm_sync', 'perm_sync_internal', 'perm_sync_authoritative'],
            ],
            'content' => [
                'label' => __('Content'),
                'icon' => 'fas fa-tags',
                'title' => __('Tags, galaxies, templates, warninglists, decaying models and regexes'),
                'flags' => [
                    'perm_tagger', 'perm_tag_editor', 'perm_galaxy_editor', 'perm_template',
                    'perm_object_template', 'perm_warninglist', 'perm_decaying', 'perm_regexp_access',
                ],
            ],
            'sharing' => [
                'label' => __('Sharing'),
                'icon' => 'fas fa-share-nodes',
                'title' => __('Sharing groups, delegation and publishing to ZMQ or Kafka'),
                'flags' => ['perm_sharing_group', 'perm_delegate', 'perm_publish_zmq', 'perm_publish_kafka'],
            ],
            'analysis' => [
                'label' => __('Analysis'),
                'icon' => 'fas fa-magnifying-glass-chart',
                'title' => __('Sightings, analyst data, feed correlations, complex queries and AI tools'),
                'flags' => [
                    'perm_sighting', 'perm_analyst_data', 'perm_view_feed_correlations',
                    'perm_complex_query', 'perm_ai_tools',
                ],
            ],
        ];
        $placed = ['perm_site_admin' => true];
        foreach ($families as $key => $family) {
            $families[$key]['flags'] = array_values(array_filter($family['flags'], function ($flag) use ($permFlags) {
                return isset($permFlags[$flag]);
            }));
            $placed += array_fill_keys($families[$key]['flags'], true);
        }
        $unplaced = array_keys(array_diff_key($permFlags, $placed));
        if (!empty($unplaced)) {
            $families['other'] = ['label' => __('Other'), 'icon' => 'fas fa-ellipsis', 'title' => '', 'flags' => $unplaced];
        }
        return array_filter($families, function ($family) {
            return !empty($family['flags']);
        });
    }

    /**
     * What the role holds, family by family. A site admin role holds every
     * flag, whatever its own say.
     *
     * @param array $role
     * @param array $permFlags Role::permFlags
     * @return array full, granted, total, families (each with on, total, names, dots)
     */
    public function permissions(array $role, array $permFlags)
    {
        $full = !empty($role['perm_site_admin']);
        $granted = 0;
        $total = 0;
        $families = $this->families($permFlags);
        foreach ($families as $key => $family) {
            $dots = '';
            $names = [];
            foreach ($family['flags'] as $flag) {
                $on = $full || !empty($role[$flag]);
                $text = $permFlags[$flag]['text'] ?? Inflector::humanize(substr($flag, 5));
                if ($on) {
                    $names[] = $text;
                }
                $dots .= sprintf(
                    '<span class="rlk-dot%s" title="%s"></span>',
                    $on ? ' is-on' : '',
                    h($text . ' — ' . ($on ? __('granted') : __('not granted'))
                        . (empty($permFlags[$flag]['title']) ? '' : "\n" . $permFlags[$flag]['title']))
                );
            }
            $families[$key] += [
                'on' => count($names),
                'total' => count($family['flags']),
                'names' => $names,
                'dots' => $dots,
            ];
            $granted += count($names);
            $total += count($family['flags']);
        }
        return ['full' => $full, 'granted' => $granted, 'total' => $total, 'families' => $families];
    }

    /**
     * Attributes making an element open the list of every flag, granted or
     * not (the .role-perm-counter popover, see mispOvermind.js).
     *
     * @param array $role
     * @param array $permFlags Role::permFlags
     * @return string
     */
    public function permissionsPopover(array $role, array $permFlags)
    {
        $full = !empty($role['perm_site_admin']);
        $flags = $permFlags;
        unset($flags['perm_site_admin']);
        $granted = 0;
        $items = '';
        foreach ($flags as $flag => $permFlag) {
            $on = $full || !empty($role[$flag]);
            $granted += $on ? 1 : 0;
            $items .= sprintf(
                '<div class="rp-item%s" title="%s"><span class="rp-name">%s</span>'
                    . '<i class="fas fa-%s rp-mark"></i></div>',
                $on ? ' rp-on' : '',
                h($permFlag['title'] ?? ''),
                h($permFlag['text'] ?? Inflector::humanize(substr($flag, 5))),
                $on ? 'check' : 'xmark'
            );
        }
        $head = $full
            ? __('Every permission, as a site admin')
            : __('%s of %s permissions granted', $granted, count($flags));
        return sprintf(
            ' role="button" tabindex="0" aria-label="%s" data-bs-toggle="popover" data-bs-html="true"'
                . ' data-bs-trigger="hover focus" data-bs-custom-class="role-perm-popover" data-bs-content="%s"',
            h($head),
            h('<div class="rp-head">' . h($head) . '</div><div class="rp-grid">' . $items . '</div>')
        );
    }

    /**
     * Default, the admin power it carries, and whether only site admins may
     * give it.
     *
     * @param array $role
     * @param array $permFlags Role::permFlags, for the titles
     * @return string
     */
    public function states(array $role, array $permFlags)
    {
        $pill = function ($class, $icon, $label, $title) {
            return sprintf(
                '<span class="rlk-state %s" title="%s"><i class="%s" aria-hidden="true"></i>%s</span>',
                $class,
                h($title),
                $icon,
                h($label)
            );
        };
        $out = '';
        if (!empty($role['default'])) {
            $out .= $pill('is-default', 'fas fa-star', __('Default'), __('Given to new users unless another role is chosen'));
        }
        if (!empty($role['perm_site_admin'])) {
            $out .= $pill('is-full', 'fas fa-shield-halved', __('Site admin'), $permFlags['perm_site_admin']['title'] ?? '');
        } elseif (!empty($role['perm_admin'])) {
            $out .= $pill('is-admin', 'fas fa-user-shield', __('Org admin'), $permFlags['perm_admin']['title'] ?? '');
        }
        if (!empty($role['restricted_to_site_admin'])) {
            $out .= $pill('is-restricted', 'fas fa-lock', __('Restricted'), __('Only site admins can give this role'));
        }
        return $out;
    }

    /**
     * The role's access to events: a meter of Role::$permissionLevelName, its
     * step named, what it allows in the title.
     *
     * @param array $role
     * @param array $levels Role::$permissionLevelName
     * @return string
     */
    public function accessLevel(array $role, array $levels)
    {
        $level = (int)($role['permission'] ?? 0);
        $glosses = [
            __('Can view events, but not create or edit them'),
            __('Can create events and edit the ones it created'),
            __('Can edit every event of its organisation'),
            __('Can edit and publish every event of its organisation'),
        ];
        $steps = '';
        foreach (array_keys($levels) as $step) {
            $steps .= $step <= $level ? '<span class="is-on"></span>' : '<span></span>';
        }
        return sprintf(
            '<span class="rlk-level" title="%s"><span class="rlk-meter" role="meter" aria-valuemin="0"'
                . ' aria-valuemax="%d" aria-valuenow="%d" aria-label="%s">%s</span>'
                . '<span class="rlk-level-t">%s</span></span>',
            h($glosses[$level] ?? ''),
            max(0, count($levels) - 1),
            $level,
            h(__('Event access')),
            $steps,
            h($levels[$level] ?? $level)
        );
    }

    /**
     * The role's limits, or the server's where it sets none. PHP reads a
     * memory limit of -1 and an execution time of 0 as no limit at all.
     *
     * @param array $role
     * @param string $defaultMemoryLimit the server's memory_limit
     * @param string $defaultMaxExecutionTime the server's max_execution_time
     * @return array memory, time, rate, restsearch => icon, value, inherited, title
     */
    public function limits(array $role, $defaultMemoryLimit, $defaultMaxExecutionTime)
    {
        $memory = (string)($role['memory_limit'] ?? '');
        $memoryValue = $memory !== '' ? $memory : (string)$defaultMemoryLimit;
        $time = (string)($role['max_execution_time'] ?? '');
        $timeValue = $time !== '' ? $time : (string)$defaultMaxExecutionTime;
        $rate = !empty($role['enforce_rate_limit']) && !empty($role['rate_limit_count'])
            ? (int)$role['rate_limit_count'] : null;

        $rest = array_key_exists('restsearch_limit_result', $role) ? $role['restsearch_limit_result'] : null;
        if ($rest !== null) {
            $restValue = empty($rest) ? __('Unlimited') : number_format((int)$rest);
            $restTitle = empty($rest)
                ? __('No limit on restSearch results')
                : __('At most %s results per restSearch call', number_format((int)$rest));
        } elseif (!empty($role['perm_site_admin'])) {
            $restValue = __('Unlimited');
            $restTitle = __('No limit on restSearch results, as a site admin role');
        } else {
            $restDefault = (int)Configure::read('MISP.default_restsearch_limit');
            $restValue = $restDefault === 0 ? __('Unlimited') : number_format($restDefault);
            $restTitle = __('restSearch results, server default');
        }

        return [
            'memory' => [
                'icon' => 'fas fa-memory',
                'value' => $memoryValue === '-1' ? __('Unlimited') : $memoryValue,
                'inherited' => $memory === '',
                'title' => $memory !== '' ? __('Memory limit') : __('Memory limit, server default'),
            ],
            'time' => [
                'icon' => 'fas fa-stopwatch',
                'value' => $timeValue === '0' ? __('Unlimited') : $timeValue . ' s',
                'inherited' => $time === '',
                'title' => $time !== '' ? __('Maximum execution time') : __('Maximum execution time, server default'),
            ],
            'rate' => [
                'icon' => 'fas fa-gauge-high',
                'value' => $rate === null ? __('Unlimited') : number_format($rate),
                'inherited' => $rate === null,
                'title' => $rate === null ? __('No search rate limit') : __('%s searches per 15 minutes', number_format($rate)),
            ],
            'restsearch' => [
                'icon' => 'fas fa-filter',
                'value' => $restValue,
                'inherited' => $rest === null,
                'title' => $restTitle,
            ],
        ];
    }

    /**
     * @param array $limit one entry of limits()
     * @param bool $icon whether to lead with its glyph
     * @return string
     */
    public function limit(array $limit, $icon = true)
    {
        return sprintf(
            '<span class="rlk-limit %s" title="%s">%s%s</span>',
            $limit['inherited'] ? 'is-default' : 'is-set',
            h($limit['title']),
            $icon ? '<i class="' . h($limit['icon']) . '" aria-hidden="true"></i>' : '',
            h($limit['value'])
        );
    }
}
