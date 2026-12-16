<?php
App::uses('AppHelper', 'View/Helper');

/**
 * A community from the MISP project's list (files/community-metadata) as
 * its index card draws it (Communities/index_card). Styled by the shared
 * parts of index-cards.css and by communities-index.css (.cyk-*). Its
 * logo is a remote URL and is never loaded, as on its page.
 */
class CommunityProfileHelper extends AppHelper
{
    public $helpers = ['Icon'];

    /**
     * A field as the list fills it: unknown ones read "undefined".
     *
     * @param array $community
     * @param string $field
     * @return string
     */
    public function stated(array $community, $field)
    {
        $value = trim((string)($community[$field] ?? ''));
        return strtolower($value) === 'undefined' ? '' : $value;
    }

    public function vetted(array $community)
    {
        if (!empty($community['misp_project_vetted'])) {
            return sprintf(
                '<span class="cyk-vet is-vetted" title="%s"><i class="fas fa-circle-check" aria-hidden="true"></i>%s</span>',
                h(__('The MISP project has vetted this community')),
                h(__('Vetted'))
            );
        }
        return sprintf(
            '<span class="cyk-vet" title="%s">%s</span>',
            h(__('The MISP project has not vetted this community')),
            h(__('Not vetted'))
        );
    }

    /**
     * How an organisation gets in; nothing when the list does not say.
     */
    public function joining(array $community)
    {
        if (!array_key_exists('self_registration', $community) || $community['self_registration'] === null) {
            return '';
        }
        if (!empty($community['self_registration'])) {
            return sprintf(
                '<span class="cyk-join is-open" title="%s"><i class="fas fa-user-plus" aria-hidden="true"></i>%s</span>',
                h(__('Organisations can sign up themselves')),
                h(__('Self-registration'))
            );
        }
        return sprintf(
            '<span class="cyk-join" title="%s"><i class="fas fa-envelope-open-text" aria-hidden="true"></i>%s</span>',
            h(__('Membership goes through its administrators')),
            h(__('On request'))
        );
    }

    /**
     * Its host as every index draws an organisation, linked to the local one
     * when this instance knows it.
     *
     * @param array $community
     * @param array $hosts CommunitiesController's communityHosts
     */
    public function host(array $community, array $hosts)
    {
        $name = $this->stated($community, 'org_name');
        $local = $hosts[strtolower((string)($community['org_uuid'] ?? ''))] ?? null;
        if ($local === null && $name === '') {
            return '<span class="dk-none">' . h(__('Host not stated')) . '</span>';
        }
        $org = $local ?? ['uuid' => (string)($community['org_uuid'] ?? ''), 'name' => $name];
        return $this->_View->element('genericElementsBS5/Badges/organisation', [
            'org' => $org,
            'orgTitle' => __('Hosts the community'),
        ]);
    }

    /**
     * Its nationality, with the flag of the country it names, a globe for
     * International and the like.
     *
     * @param array $community
     * @param array $codes CommunitiesController's communityCountries
     */
    public function country(array $community, array $codes)
    {
        $name = $this->stated($community, 'nationality');
        if ($name === '') {
            return '';
        }
        $code = $codes[$name] ?? null;
        $flag = $code ? $this->Icon->countryFlag($code, $name) : '';
        if ($flag === '') {
            $flag = sprintf('<i class="fas %s" aria-hidden="true"></i>', $name === 'Europe' ? 'fa-earth-europe' : 'fa-globe');
        }
        return sprintf('<span class="cyk-country" title="%s">%s<span>%s</span></span>', h(__('Nationality: %s', $name)), $flag, h($name));
    }

    public function type(array $community)
    {
        $type = $this->stated($community, 'type');
        if ($type === '') {
            return '';
        }
        return sprintf(
            '<span class="cyk-type" title="%s"><i class="fas fa-shapes" aria-hidden="true"></i>%s</span>',
            h(__('Type: %s', $type)),
            h($type)
        );
    }

    /**
     * Its website by host name, opened in a new tab.
     */
    public function site(array $community)
    {
        $url = $this->stated($community, 'url');
        if ($url === '') {
            return '';
        }
        $host = parse_url($url, PHP_URL_HOST);
        if (!preg_match('/^https?:\/\//i', $url) || empty($host)) {
            return sprintf('<span class="cyk-site" title="%s"><i class="fas fa-globe" aria-hidden="true"></i><span>%s</span></span>', h($url), h($url));
        }
        return sprintf(
            '<a class="cyk-site" href="%s" target="_blank" rel="noreferrer noopener" title="%s"><i class="fas fa-arrow-up-right-from-square" aria-hidden="true"></i><span>%s</span></a>',
            h($url),
            h(__('Website: %s', $url)),
            h(preg_replace('/^www\./i', '', $host))
        );
    }

    /**
     * How to reach it: its address, and whether it publishes a PGP key.
     */
    public function contact(array $community, $viewUrl)
    {
        $html = '';
        $email = $this->stated($community, 'email');
        if ($email !== '') {
            $html .= sprintf(
                '<a class="cyk-ic" href="mailto:%s" title="%s" aria-label="%s"><i class="fas fa-envelope"></i></a>',
                h($email),
                h(__('Contact: %s', $email)),
                h(__('Contact: %s', $email))
            );
        }
        if ($this->stated($community, 'pgp_key') !== '') {
            $html .= sprintf(
                '<a class="cyk-ic" href="%s" title="%s" aria-label="%s"><i class="fas fa-key"></i></a>',
                h($viewUrl),
                h(__('PGP key on its page')),
                h(__('PGP key on its page'))
            );
        }
        return $html;
    }
}
