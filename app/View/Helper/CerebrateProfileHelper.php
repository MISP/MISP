<?php
App::uses('AppHelper', 'View/Helper');

/**
 * A linked Cerebrate as its index draws it, in both its card
 * (Cerebrates/index_card) and its table: where it is reached, whether
 * calls can authenticate, what it pulls and the route it takes. Styled by
 * cerebrates-index.css (.cbk-*), on the events index's card tokens. The
 * auth key itself is never drawn, only whether one is set.
 */
class CerebrateProfileHelper extends AppHelper
{
    /**
     * Its URL without the https:// it goes without saying; plain HTTP is
     * spelt out and flagged, the key travelling in clear.
     */
    public function endpoint(array $cerebrate)
    {
        $url = trim((string)($cerebrate['url'] ?? ''));
        if ($url === '') {
            return '<span class="dk-none">' . h(__('No URL')) . '</span>';
        }
        $secure = (bool)preg_match('/^https:\/\//i', $url);
        $shown = $secure ? preg_replace('/^https:\/\//i', '', $url) : $url;
        $title = $secure ? __('Reached over HTTPS: %s', $url) : __('Plain HTTP: its auth key travels unencrypted (%s)', $url);
        $inner = sprintf(
            '<i class="fas %s" aria-hidden="true"></i><span>%s</span>',
            $secure ? 'fa-lock' : 'fa-lock-open',
            h(rtrim($shown, '/'))
        );
        if (!preg_match('/^https?:\/\//i', $url)) {
            return sprintf('<span class="cbk-url is-plain" title="%s">%s</span>', h($title), $inner);
        }
        return sprintf(
            '<a class="cbk-url%s" href="%s" target="_blank" rel="noreferrer noopener" title="%s">%s</a>',
            $secure ? '' : ' is-plain',
            h($url),
            h($title),
            $inner
        );
    }

    public function hasKey(array $cerebrate)
    {
        return !empty($cerebrate['authkey']);
    }

    /**
     * The card's word on the key: a quiet glyph when set, the warning that
     * calls cannot authenticate when not.
     */
    public function keyState(array $cerebrate)
    {
        if ($this->hasKey($cerebrate)) {
            $title = __('Auth key set; the key itself is never displayed');
            return sprintf(
                '<span class="cbk-key is-set" role="img" title="%s" aria-label="%s"><i class="fas fa-key" aria-hidden="true"></i></span>',
                h($title),
                h($title)
            );
        }
        return sprintf(
            '<span class="cbk-key is-missing" title="%s"><i class="fas fa-triangle-exclamation" aria-hidden="true"></i>%s</span>',
            h(__('Calls to this Cerebrate cannot authenticate until a key is set')),
            h(__('No auth key'))
        );
    }

    /**
     * The table's glyph for the key, drawn as its other yes/no columns are.
     */
    public function keyGlyph(array $cerebrate)
    {
        if ($this->hasKey($cerebrate)) {
            $title = __('Auth key set');
            return sprintf('<i class="fas fa-check-circle text-success" style="font-size:1.3em" title="%s" aria-label="%s"></i>', h($title), h($title));
        }
        $title = __('No auth key: calls to this Cerebrate cannot authenticate');
        return sprintf('<i class="fas fa-triangle-exclamation cbk-nokey" style="font-size:1.2em" title="%s" aria-label="%s"></i>', h($title), h($title));
    }

    /**
     * What it pulls, one chip each, as the add/edit form words and tints
     * them; neither leaves it a lookup directory.
     */
    public function pulls(array $cerebrate)
    {
        $kinds = [
            'pull_orgs' => ['fas fa-building', 'is-orgs', __('Organisations'), __('Fetches the organisations this Cerebrate knows')],
            'pull_sharing_groups' => ['misp-icon misp-icon-sharing-group misp-simple', 'is-sgs', __('Sharing groups'), __('Fetches the sharing groups it publishes')],
        ];
        $chips = '';
        foreach ($kinds as $field => [$icon, $class, $label, $title]) {
            if (!empty($cerebrate[$field])) {
                $chips .= sprintf(
                    '<span class="cbk-pull %s" title="%s"><i class="%s" aria-hidden="true"></i>%s</span>',
                    $class,
                    h($title),
                    h($icon),
                    h($label)
                );
            }
        }
        if ($chips === '') {
            return sprintf(
                '<span class="dk-none" title="%s">%s</span>',
                h(__('Neither is pulled: its records are looked up from its page')),
                h(__('Lookups only'))
            );
        }
        return $chips;
    }

    /**
     * How it is reached: around the configured proxy, through it, or
     * directly when there is none.
     */
    public function route(array $cerebrate)
    {
        if (!empty($cerebrate['skip_proxy'])) {
            [$label, $title] = [__('Direct, proxy skipped'), __('Reached directly, ignoring the configured proxy')];
        } elseif (Configure::read('Proxy.host')) {
            [$label, $title] = [__('Through the proxy'), __('Reached through the proxy configured for this instance')];
        } else {
            [$label, $title] = [__('Direct'), __('No proxy is configured for this instance')];
        }
        return sprintf('<span class="cbk-text" title="%s">%s</span>', h($title), h($label));
    }
}
