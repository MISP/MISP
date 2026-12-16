<?php
App::uses('AppHelper', 'View/Helper');
App::uses('EventCardTool', 'Tools/EventOverview');

/**
 * The pieces the users index draws in both its card (Users/index_card) and
 * its table: the user's avatar, the states worth flagging, when it last
 * signed in or called the API, and how it is secured. The avatar and the
 * states also serve the user's page and the auth keys index. Styled by
 * user-identity.css and users-index.css (.usk-*).
 */
class UserProfileHelper extends AppHelper
{
    public $helpers = ['UserName'];

    /** Past this, as the index's "Inactive" filter, the account is idle. */
    const IDLE_DAYS = 30;

    /**
     * @param string $email
     * @return string the name the user's own page is headed with
     */
    public function name($email)
    {
        return $this->UserName->convertEmailToName((string)$email);
    }

    /**
     * @param string $email
     * @return string up to two letters of the address's local part
     */
    public function initials($email)
    {
        $local = strstr((string)$email, '@', true);
        $local = $local === false ? (string)$email : $local;
        $parts = preg_split('/[^\p{L}\p{N}]+/u', $local, -1, PREG_SPLIT_NO_EMPTY);
        if (empty($parts)) {
            return '?';
        }
        $letters = count($parts) > 1
            ? mb_substr($parts[0], 0, 1) . mb_substr($parts[1], 0, 1)
            : mb_substr($parts[0], 0, 2);
        return mb_strtoupper($letters, 'UTF-8');
    }

    /**
     * @param array $user
     * @return int the hue of the user's tint, steady across pages
     */
    public function hue(array $user)
    {
        return crc32(strtolower((string)($user['email'] ?? ''))) % 360;
    }

    /**
     * Initials on the user's tint, greyed out once the account is disabled.
     * Styled by user-identity.css.
     *
     * @param array $user
     * @param string $class e.g. is-lg
     * @return string
     */
    public function avatar(array $user, $class = '')
    {
        return sprintf(
            '<span class="usk-avatar%s%s" style="--uh: %d;" aria-hidden="true">%s</span>',
            empty($user['disabled']) ? '' : ' is-off',
            $class === '' ? '' : ' ' . h($class),
            $this->hue($user),
            h($this->initials($user['email'] ?? ''))
        );
    }

    /**
     * @param array $user
     * @return int the latest sign-in or API call, 0 for none
     */
    public function lastActive(array $user)
    {
        return max((int)($user['current_login'] ?? 0), (int)($user['last_api_access'] ?? 0));
    }

    /**
     * The states worth a pill, most pressing first.
     *
     * @param array $user
     * @param array $options me (the reader's id), monitoring (bool),
     *                       server (bound server's name), status (bool,
     *                       include Disabled)
     * @return string
     */
    public function states(array $user, array $options = [])
    {
        $pills = [];
        if (!empty($options['status']) && !empty($user['disabled'])) {
            $pills[] = ['is-off', 'fas fa-user-slash', __('Disabled'), __('Cannot sign in or use the API')];
        }
        if (!empty($options['me']) && (string)$options['me'] === (string)($user['id'] ?? '')) {
            $pills[] = ['is-self', 'fas fa-circle-user', __('You'), __('The account you are signed in with')];
        }
        if (!empty($user['change_pw'])) {
            $pills[] = ['is-pw', 'fas fa-rotate', __('New password'), __('Must change its password at the next sign-in')];
        }
        if (!empty($options['monitoring']) && !empty($user['monitored'])) {
            $pills[] = ['is-watch', 'fas fa-eye', __('Monitored'), __('Every request it makes is logged')];
        }
        $last = $this->lastActive($user);
        if ($last > 0 && $last < time() - self::IDLE_DAYS * 86400) {
            $pills[] = ['is-idle', 'fas fa-moon', __('Inactive'), __('No sign-in or API call for %s days', self::IDLE_DAYS)];
        }
        if (!empty($options['server'])) {
            $pills[] = ['is-sync', 'fas fa-server', $options['server'], __('Bound to the sync server %s', $options['server'])];
        }
        $out = '';
        foreach ($pills as [$class, $icon, $label, $title]) {
            $out .= sprintf(
                '<span class="usk-state %s" title="%s"><i class="%s" aria-hidden="true"></i><span>%s</span></span>',
                $class,
                h($title),
                $icon,
                h($label)
            );
        }
        return $out;
    }

    /**
     * When something last happened, in a grey badge as on the user's page.
     *
     * @param int|null $timestamp
     * @param string $what the tooltip, %s the date
     * @param string $more a further line for the tooltip
     * @return string
     */
    public function when($timestamp, $what, $more = '')
    {
        $timestamp = (int)$timestamp;
        if ($timestamp <= 0) {
            return sprintf('<span class="usk-when is-never">%s</span>', h(__('Never')));
        }
        return sprintf(
            '<span class="usk-when" title="%s">%s</span>',
            h(sprintf($what, date('Y-m-d H:i', $timestamp)) . ($more === '' ? '' : "\n" . $more)),
            h(EventCardTool::ago($timestamp, time()))
        );
    }

    /**
     * @param array $user
     * @param array $role the user's role (perm_auth)
     * @return string its last API call, or why it has none
     */
    public function api(array $user, array $role)
    {
        if (empty($role['perm_auth'])) {
            return sprintf(
                '<span class="usk-when is-never" title="%s"><i class="fas fa-ban" aria-hidden="true"></i>%s</span>',
                h(__('Its role does not grant auth keys')),
                h(__('No access'))
            );
        }
        return $this->when($user['last_api_access'] ?? 0, __('Last API call on %s'));
    }

    /**
     * Online for the reader's own account alone, as on the user's page:
     * MISP keeps no presence, and a recent sign-in is not one.
     *
     * @param array $user
     * @param int|string|null $meId the reader's id
     * @return string
     */
    public function signIn(array $user, $meId = null)
    {
        if ($meId !== null && (string)$meId === (string)($user['id'] ?? '')) {
            return sprintf(
                '<span class="usk-when is-online"><i class="fas fa-circle" aria-hidden="true"></i>%s</span>',
                h(__('Online now'))
            );
        }
        $previous = (int)($user['last_login'] ?? 0);
        return $this->when(
            $user['current_login'] ?? 0,
            __('Signed in on %s'),
            $previous > 0 ? __('The time before: %s', date('Y-m-d H:i', $previous)) : ''
        );
    }

    /**
     * How the account is secured, as chips: on in colour, off dashed.
     *
     * @param array $user
     * @param array $options otp, smime, external (whether the instance offers
     *                       them), external_name
     * @return string
     */
    public function security(array $user, array $options)
    {
        $chips = [];
        if (!empty($options['otp'])) {
            $on = !empty($user['totp']);
            $chips[] = [$on, 'fas fa-mobile-screen', __('2FA'), $on ? __('Two-factor enabled') : __('No two-factor: the password alone signs in')];
        }
        $on = !empty($user['gpgkey']);
        $chips[] = [$on, 'fas fa-lock', __('PGP'), $on ? __('PGP key set') : __('No PGP key: notifications go out unencrypted')];
        if (!empty($options['smime'])) {
            $on = !empty($user['certif_public']);
            $chips[] = [$on, 'fas fa-certificate', __('S/MIME'), $on ? __('S/MIME certificate set') : __('No S/MIME certificate')];
        }
        if (!empty($options['external']) && !empty($user['external_auth_required'])) {
            $chips[] = [true, 'fas fa-id-badge', __('SSO'), __('Signs in through %s', $options['external_name'] ?? __('External authentication'))];
        }
        $out = '';
        foreach ($chips as [$on, $icon, $label, $title]) {
            $out .= sprintf(
                '<span class="dk-chip usk-sec %s" title="%s"><i class="%s" aria-hidden="true"></i><span>%s</span></span>',
                $on ? 'is-on' : 'is-off',
                h($title),
                $icon,
                h($label)
            );
        }
        return $out;
    }

    /**
     * @param array $user
     * @param string[] $keys the notification fields, autoalert first
     * @return array on, total, and the names of those on
     */
    public function notifications(array $user, array $keys)
    {
        $names = [
            'autoalert' => __('Event published'),
            'notification_daily' => __('Daily digest'),
            'notification_weekly' => __('Weekly digest'),
            'notification_monthly' => __('Monthly digest'),
        ];
        $on = [];
        foreach ($keys as $key) {
            if (!empty($user[$key])) {
                $on[] = $names[$key] ?? $key;
            }
        }
        return ['on' => count($on), 'total' => count($keys), 'names' => $on];
    }

    /**
     * @param array $user
     * @return string Active or Disabled
     */
    public function status(array $user)
    {
        $off = !empty($user['disabled']);
        return sprintf(
            '<span class="usk-status %s"><i class="fas %s" aria-hidden="true"></i>%s</span>',
            $off ? 'is-off' : 'is-on',
            $off ? 'fa-user-slash' : 'fa-circle-check',
            h($off ? __('Disabled') : __('Active'))
        );
    }
}
