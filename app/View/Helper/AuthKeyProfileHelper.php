<?php
App::uses('AppHelper', 'View/Helper');
App::uses('EventCardTool', 'Tools/EventOverview');

/**
 * The pieces the auth keys index draws in both its card
 * (AuthKeys/index_card) and its table (the authkey, expiration and ip_list
 * index fields): the key masked, its lifetime, the addresses it is tied to,
 * its last use. Styled by authkeys-index.css (.akk-*).
 */
class AuthKeyProfileHelper extends AppHelper
{
    /** Days left at which a key reads as about to expire. */
    const SOON_DAYS = 7;

    /**
     * @param array $key
     * @return string the key's start and end around a run of bullets
     */
    public function masked(array $key)
    {
        return h($key['authkey_start'] ?? '')
            . '<span class="akk-mask">' . str_repeat('&bull;', 8) . '</span>'
            . h($key['authkey_end'] ?? '');
    }

    /**
     * How much of the key's lifetime has run.
     *
     * @param array $key
     * @return array state (is-open, is-ok, is-soon, is-over), share (percent
     *               run), days_left, expiration, and end: icon, label, title
     */
    public function lifetime(array $key)
    {
        $now = time();
        $created = (int)($key['created'] ?? 0);
        $expiration = (int)($key['expiration'] ?? 0);
        if ($expiration === 0) {
            return [
                'state' => 'is-open', 'share' => 0, 'days_left' => null, 'expiration' => 0,
                'end' => ['fas fa-infinity', __('Never expires'), __('Valid until revoked')],
            ];
        }
        if ($expiration <= $now) {
            return [
                'state' => 'is-over', 'share' => 100, 'days_left' => null, 'expiration' => $expiration,
                'end' => [
                    'fas fa-hourglass-end',
                    __('Expired %s', EventCardTool::ago($expiration, $now)),
                    __('Expired on %s', date('Y-m-d H:i', $expiration)),
                ],
            ];
        }
        $days = (int)ceil(($expiration - $now) / 86400);
        $span = $expiration - $created;
        return [
            'state' => $days <= self::SOON_DAYS ? 'is-soon' : 'is-ok',
            'share' => $span > 0 ? max(2, min(100, (int)round(100 * ($now - $created) / $span))) : 0,
            'days_left' => $days,
            'expiration' => $expiration,
            'end' => [
                'fas fa-hourglass-half',
                __n('Expires in %s day', 'Expires in %s days', $days, $days),
                __('Expires on %s', date('Y-m-d H:i', $expiration)),
            ],
        ];
    }

    /**
     * @param array $life from lifetime()
     * @return string
     */
    public function lifeBar(array $life)
    {
        return sprintf(
            '<div class="akk-life-bar" role="img" aria-label="%s"><span style="width: %d%%;"></span></div>',
            h($life['end'][1]),
            $life['share']
        );
    }

    /**
     * @param array $life from lifetime()
     * @return string the end of its lifetime, as a dated line
     */
    public function lifeEnd(array $life)
    {
        return sprintf(
            '<span class="akk-life-end" title="%s"><i class="%s" aria-hidden="true"></i>%s</span>',
            h($life['end'][2]),
            h($life['end'][0]),
            h($life['end'][1])
        );
    }

    /**
     * @param mixed $ips an address list as AuthKey::afterFind() leaves it
     * @return string[]
     */
    public function ips($ips)
    {
        return is_array($ips) ? array_values(array_filter(array_map('strval', $ips), 'strlen')) : [];
    }

    /**
     * Addresses as chips; past $limit, the rest fold into a +N one.
     *
     * @param string[] $ips
     * @param string $class is-allowed or is-seen
     * @param int|null $limit
     * @return string
     */
    public function ipChips(array $ips, $class, $limit = null)
    {
        $shown = $limit === null ? $ips : array_slice($ips, 0, $limit);
        $out = '';
        foreach ($shown as $ip) {
            $out .= '<span class="dk-chip is-mit akk-ip ' . h($class) . '"><span>' . h($ip) . '</span></span>';
        }
        $rest = array_slice($ips, count($shown));
        if (!empty($rest)) {
            $out .= sprintf(
                '<span class="dk-chip akk-ip-more" title="%s">+%d</span>',
                h(implode("\n", $rest)),
                count($rest)
            );
        }
        return $out;
    }

    /**
     * @param int|null $timestamp the key's last logged use
     * @param bool $verb "Used 3 h ago" rather than "3 h ago"
     * @return string
     */
    public function lastUsed($timestamp, $verb = true)
    {
        if (empty($timestamp)) {
            return sprintf(
                '<span class="akk-used is-never" title="%s"><i class="fas fa-clock-rotate-left" aria-hidden="true"></i>%s</span>',
                h(__('No request made with it has been logged')),
                h(__('Never used'))
            );
        }
        $ago = EventCardTool::ago((int)$timestamp, time());
        return sprintf(
            '<span class="akk-used" title="%s"><i class="fas fa-clock-rotate-left" aria-hidden="true"></i>%s</span>',
            h(__('Last used on %s', date('Y-m-d H:i', (int)$timestamp))),
            h($verb ? __('Used %s', $ago) : $ago)
        );
    }
}
