<?php
App::uses('AppHelper', 'View/Helper');

/**
 * A linked TAXII server as its index draws it, in both its card
 * (TaxiiServers/index_card) and its table: where events are pushed, by
 * which filter, with what credentials. Styled by the shared parts of
 * index-cards.css and by taxii-servers-index.css (.txs-*). The credential
 * itself never reaches the page, only its kind and whether one is set.
 */
class TaxiiServerProfileHelper extends AppHelper
{
    /** Filter chips a card or a cell shows before folding the rest. */
    const FILTER_CHIPS = 2;

    public function state(array $server)
    {
        if (!empty($server['enabled'])) {
            return sprintf(
                '<span class="dk-status is-on" title="%s"><i class="fas fa-power-off" aria-hidden="true"></i>%s</span>',
                h(__('Events can be pushed to it')),
                h(__('Enabled'))
            );
        }
        return sprintf(
            '<span class="dk-status is-off" title="%s"><i class="fas fa-power-off" aria-hidden="true"></i>%s</span>',
            h(__('Nothing can be pushed to it')),
            h(__('Disabled'))
        );
    }

    /**
     * The API root events are pushed to, without the https:// it goes
     * without saying; plain HTTP is spelt out and flagged.
     */
    public function endpoint(array $server)
    {
        $url = trim((string)($server['api_root'] ?? ''));
        if ($url === '') {
            return sprintf(
                '<span class="dk-url is-missing" title="%s"><i class="fas fa-triangle-exclamation" aria-hidden="true"></i><span>%s</span></span>',
                h(__('Collections and objects cannot be queried, nor events pushed, until an API root is set')),
                h(__('No API root'))
            );
        }
        $secure = (bool)preg_match('/^https:\/\//i', $url);
        $shown = rtrim($secure ? preg_replace('/^https:\/\//i', '', $url) : $url, '/');
        $title = $secure
            ? __('API root, over HTTPS: %s', $url)
            : __('API root over plain HTTP: its credentials travel unencrypted (%s)', $url);
        $inner = sprintf('<i class="fas %s" aria-hidden="true"></i><span>%s</span>', $secure ? 'fa-lock' : 'fa-lock-open', h($shown));
        if (!preg_match('/^https?:\/\//i', $url)) {
            return sprintf('<span class="dk-url is-weak" title="%s">%s</span>', h($title), $inner);
        }
        return sprintf(
            '<a class="dk-url%s" href="%s" target="_blank" rel="noreferrer noopener" title="%s">%s</a>',
            $secure ? '' : ' is-weak',
            h($url),
            h($title),
            $inner
        );
    }

    /**
     * The collection events land in; none leaves nothing to push to.
     */
    public function collection(array $server)
    {
        $collection = trim((string)($server['collection'] ?? ''));
        if ($collection === '') {
            return sprintf(
                '<span class="dk-path is-missing" title="%s"><i class="fas fa-triangle-exclamation" aria-hidden="true"></i>%s</span>',
                h(__('Nothing can be pushed until one is picked from its collections')),
                h(__('No collection'))
            );
        }
        return sprintf(
            '<span class="dk-path" title="%s"><i class="fas fa-folder" aria-hidden="true"></i><span>%s</span></span>',
            h(__('Collection %s', $collection)),
            h($collection)
        );
    }

    /**
     * @return string basic|bearer|none
     */
    public function authKind(array $server)
    {
        if (trim((string)($server['api_key'] ?? '')) === '') {
            return 'none';
        }
        return ($server['auth_type'] ?? 'basic') === 'bearer' ? 'bearer' : 'basic';
    }

    /**
     * How it authenticates. The card keeps quiet when credentials are set
     * (a glyph); the table names the kind. Missing ones are flagged in both.
     */
    public function auth(array $server, $table = false)
    {
        $kinds = [
            'basic' => ['fa-user-lock', __('Basic'), __('Basic authentication; the password is never displayed')],
            'bearer' => ['fa-key', __('Bearer'), __('Bearer token; the token is never displayed')],
            'none' => ['fa-triangle-exclamation', __('No credentials'), __('Calls to this server cannot authenticate until credentials are set')],
        ];
        $kind = $this->authKind($server);
        [$icon, $label, $title] = $kinds[$kind];
        if (!$table && $kind !== 'none') {
            return sprintf(
                '<span class="dk-key is-set" role="img" title="%s" aria-label="%s"><i class="fas %s" aria-hidden="true"></i></span>',
                h($title),
                h($title),
                $icon
            );
        }
        return sprintf(
            '<span class="%s%s" title="%s"><i class="fas %s" aria-hidden="true"></i>%s</span>',
            $table ? 'txs-auth' : 'dk-key',
            $kind === 'none' ? ' is-missing' : '',
            h($title),
            $icon,
            h($kind === 'none' && $table ? __('None') : $label)
        );
    }

    /**
     * Who runs it, a free text: the organisation of this instance it names,
     * linked, or the name alone.
     *
     * @param array $server
     * @param array $owners TaxiiServersController's taxiiOwners
     */
    public function owner(array $server, array $owners)
    {
        $name = trim((string)($server['owner'] ?? ''));
        if ($name === '') {
            return '<span class="dk-none">' . h(__('Owner not stated')) . '</span>';
        }
        return $this->_View->element('genericElementsBS5/Badges/organisation', [
            'org' => $owners[mb_strtolower($name)] ?? ['name' => $name],
            'orgTitle' => __('Runs the server'),
        ]);
    }

    /**
     * Its push filter as rules, one per key: a tags rule with OR and NOT
     * gives one for the tags it wants and one, negated, for those it bars.
     *
     * @return array [key, values, negated]
     */
    public function filterRules(array $server)
    {
        $filters = json_decode((string)($server['filters'] ?? ''), true);
        if (!is_array($filters)) {
            return [];
        }
        $text = function ($value) {
            if (is_bool($value)) {
                return $value ? 'true' : 'false';
            }
            return is_scalar($value) || $value === null ? (string)$value : json_encode($value);
        };
        $rules = [];
        foreach ($filters as $key => $value) {
            if (is_array($value) && (isset($value['OR']) || isset($value['AND']) || isset($value['NOT']))) {
                $wanted = array_merge((array)($value['OR'] ?? []), (array)($value['AND'] ?? []));
                if ($wanted) {
                    $rules[] = [(string)$key, array_map($text, $wanted), false];
                }
                if (!empty($value['NOT'])) {
                    $rules[] = [(string)$key, array_map($text, (array)$value['NOT']), true];
                }
                continue;
            }
            $rules[] = [(string)$key, array_map($text, is_array($value) ? array_values($value) : [$value]), false];
        }
        return $rules;
    }

    /**
     * The push filter as chips, the first few shown and the rest folded
     * into a count; every event it can see when there is none.
     */
    public function filters(array $server)
    {
        $rules = $this->filterRules($server);
        if (empty($rules)) {
            return sprintf(
                '<span class="dk-none" title="%s">%s</span>',
                h(__('No filter: every event the user running the push can see is sent')),
                h(__('Every event'))
            );
        }
        $line = function (array $rule) {
            return $rule[0] . ($rule[2] ? ' ≠ ' : ': ') . implode(', ', $rule[1]);
        };
        $chips = '';
        foreach (array_slice($rules, 0, self::FILTER_CHIPS) as $rule) {
            $values = implode(', ', $rule[1]);
            // A short value keeps its width: the long ones give way
            $chips .= sprintf(
                '<span class="txs-f%s%s" title="%s"><small>%s</small><span>%s</span></span>',
                $rule[2] ? ' is-not' : '',
                mb_strlen($values) <= 10 ? ' is-short' : '',
                h($line($rule)),
                h($rule[0] . ($rule[2] ? ' ≠' : '')),
                h($values)
            );
        }
        $rest = array_slice($rules, self::FILTER_CHIPS);
        if ($rest) {
            $chips .= sprintf(
                '<span class="txs-f is-fold" title="%s">+%d</span>',
                h(implode("\n", array_map($line, $rest))),
                count($rest)
            );
        }
        return $chips;
    }
}
