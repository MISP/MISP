<?php
App::uses('AppHelper', 'View/Helper');
App::uses('EventCardTool', 'Tools/EventOverview');

/**
 * The pieces the organisations index draws in both its card
 * (Organisations/index_card) and its table: local or remote, the user count,
 * its country and the email domains its users are held to. Styled by
 * organisations-index.css (.ogk-*), on the events index's card tokens.
 */
class OrgProfileHelper extends AppHelper
{
    public $helpers = ['Icon'];

    /**
     * The flag and name of the org's nationality, a globe for one outside
     * the country galaxy (Europe, International, legacy names); empty when
     * none is set.
     *
     * @param array $org with country_code, as OrganisationsController sets it
     * @return string
     */
    public function country(array $org)
    {
        $name = trim((string)($org['nationality'] ?? ''));
        if ($name === '') {
            return '';
        }
        $flag = empty($org['country_code']) ? '' : $this->Icon->countryFlag($org['country_code'], $name);
        if ($flag === '') {
            $flag = sprintf('<i class="fas %s" aria-hidden="true"></i>', $name === 'Europe' ? 'fa-earth-europe' : 'fa-globe');
        }
        return sprintf('<span class="ogk-country" title="%s">%s<span>%s</span></span>', h($name), $flag, h($name));
    }

    /**
     * @param array $org
     * @return string[]
     */
    public function domainList(array $org)
    {
        $domains = $org['restricted_to_domain'] ?? [];
        if (!is_array($domains)) {
            $domains = preg_split('/[\r\n,]+/', (string)$domains, -1, PREG_SPLIT_NO_EMPTY);
        }
        return array_values(array_filter(array_map('trim', $domains), 'strlen'));
    }

    public function state(array $org)
    {
        if (!empty($org['local'])) {
            return sprintf(
                '<span class="ogk-state is-local" title="%s"><i class="fas fa-house" aria-hidden="true"></i>%s</span>',
                h(__('A member of this instance: its users sign in here')),
                h(__('Local'))
            );
        }
        return sprintf(
            '<span class="ogk-state is-remote" title="%s"><i class="fas fa-globe" aria-hidden="true"></i>%s</span>',
            h(__('Known from shared data, with no users here')),
            h(__('Remote'))
        );
    }

    public function mine()
    {
        return sprintf(
            '<span class="ogk-state is-mine" title="%s"><i class="fas fa-circle-user" aria-hidden="true"></i>%s</span>',
            h(__('The organisation you belong to')),
            h(__('Yours'))
        );
    }

    /**
     * @param array $org
     * @param string|null $url the users index on this org, when the reader may open it
     * @return string
     */
    public function users(array $org, $url = null)
    {
        $count = (int)($org['user_count'] ?? 0);
        $title = __n('%s user', '%s users', $count, $count);
        $inner = '<i class="fas fa-users" aria-hidden="true"></i><b>' . h(EventCardTool::compactCount($count)) . '</b>';
        if ($count && $url) {
            return sprintf(
                '<a class="dk-n ogk-users" href="%s" title="%s">%s</a>',
                h($url),
                h(__('%s: show them', $title)),
                $inner
            );
        }
        return sprintf(
            '<span class="dk-n ogk-users%s" title="%s">%s</span>',
            $count ? '' : ' is-zero',
            h($title),
            $inner
        );
    }

    /**
     * The first $max domains as chips, the rest folded into a count.
     * Unrestricted: "Any domain" for a local org, nothing for a remote one,
     * which has no users here to restrict.
     *
     * @param array $org
     * @param int $max
     * @return string
     */
    public function domains(array $org, $max = 2)
    {
        $domains = $this->domainList($org);
        if (empty($domains)) {
            if (empty($org['local'])) {
                return '';
            }
            return sprintf(
                '<span class="dk-none" title="%s">%s</span>',
                h(__('Its users may have an address on any domain')),
                h(__('Any domain'))
            );
        }
        $chips = '';
        foreach (array_slice($domains, 0, $max) as $domain) {
            $chips .= '<span class="dk-chip is-mit"><span>' . h($domain) . '</span></span>';
        }
        if (count($domains) > $max) {
            $chips .= '<span class="dk-chip ogk-more">+' . (count($domains) - $max) . '</span>';
        }
        return sprintf(
            '<span class="ogk-lane" title="%s">%s</span>',
            h(__('Users must have an address on: %s', implode(', ', $domains))),
            $chips
        );
    }
}
