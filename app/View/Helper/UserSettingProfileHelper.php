<?php
App::uses('AppHelper', 'View/Helper');

/**
 * The pieces the user settings index draws in both its card
 * (UserSettings/index_card) and its table: what a setting is called, its
 * value read by kind, and the states worth flagging. Styled
 * by user-settings-index.css (.ust-*).
 */
class UserSettingProfileHelper extends AppHelper
{
    /**
     * @param string $setting
     * @return string the name the index gives it
     */
    public function label($setting)
    {
        $known = [
            'module_api_keys' => __('Module API keys'),
            'publish_alert_filter' => __('Publish alert filter'),
            'dashboard' => __('Dashboard layout'),
            'homepage' => __('Home page'),
            'default_restsearch_parameters' => __('Default restSearch parameters'),
            'tag_numerical_value_override' => __('Tag numerical values'),
            'event_index_hide_columns' => __('Hidden event index columns'),
            'oidc' => __('OpenID Connect data'),
            'analyst_profile_comparison_set' => __('Analyst profile comparison set'),
            'periodic_notification_filters' => __('Periodic summary filters'),
            'ui_bootstrap_theme' => __('Interface theme'),
            'event_template_user_form_mode' => __('Event template form mode'),
            'dashboard_theme' => __('Dashboard appearance'),
            'onboarding_pending' => __('Onboarding tour pending'),
            'value_intelligence_recent' => __('Recent values'),
            'active_workspace' => __('Active workspace'),
            'recent_workspaces' => __('Recent workspaces'),
            'mispql_history' => __('MispQL history'),
            'analyst_profile' => __('Analyst profile'),
        ];
        return $known[$setting] ?? ucfirst(str_replace('_', ' ', (string)$setting));
    }

    /**
     * A value as the index reads it, by kind.
     *
     * @param mixed $value decoded, as UserSetting::afterFind() leaves it
     * @return array kind (empty, bool, number, text, list, object), label,
     *               preview (one line), copy (what the copy button copies)
     */
    public function readValue($value)
    {
        $flags = JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE;
        if ($value === null || $value === '' || $value === []) {
            return ['kind' => 'empty', 'label' => __('Empty'), 'preview' => '', 'copy' => ''];
        }
        if (is_bool($value)) {
            $text = $value ? 'true' : 'false';
            return ['kind' => 'bool', 'label' => __('Boolean'), 'preview' => $text, 'copy' => $text];
        }
        if (is_int($value) || is_float($value)) {
            return ['kind' => 'number', 'label' => __('Number'), 'preview' => (string)$value, 'copy' => (string)$value];
        }
        if (is_string($value)) {
            return ['kind' => 'text', 'label' => __('Text'), 'preview' => $value, 'copy' => $value];
        }
        $isList = array_is_list($value);
        return [
            'kind' => $isList ? 'list' : 'object',
            'label' => $isList
                ? __n('%s item', '%s items', count($value), count($value))
                : __n('%s key', '%s keys', count($value), count($value)),
            'preview' => json_encode($value, $flags),
            'copy' => json_encode($value, $flags | JSON_PRETTY_PRINT),
        ];
    }

    /**
     * @param array $setting the row's UserSetting
     * @return string pills: internal, unused, restricted
     */
    public function states(array $setting)
    {
        $out = '';
        if (!empty($setting['_internal'])) {
            $out .= $this->pill('is-internal', 'fas fa-gear', __('Internal'), __('Written by MISP itself, not typed in: only a site admin sees it'));
        } elseif (isset($setting['_known']) && !$setting['_known']) {
            $out .= $this->pill('is-unused', 'fas fa-ghost', __('Unused'), __('This MISP does not read this setting: it can be deleted'));
        }
        $restricted = $setting['restricted'] ?? [];
        foreach (is_array($restricted) ? $restricted : preg_split('/\s*,\s*/', (string)$restricted, -1, PREG_SPLIT_NO_EMPTY) as $perm) {
            $out .= $this->pill('is-restricted', 'fas fa-lock', $perm, __('Needs the %s permission', $perm));
        }
        return $out;
    }

    private function pill($class, $icon, $label, $title)
    {
        return sprintf(
            '<span class="ust-state %s" title="%s"><i class="%s" aria-hidden="true"></i><span>%s</span></span>',
            $class,
            h($title),
            $icon,
            h($label)
        );
    }
}
