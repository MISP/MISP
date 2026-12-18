<?php
/**
 * Periodic summary settings: which digests are emailed, which events a
 * summary covers and what it shows. A page from the account menu, a modal
 * from the summary page.
 */
$isAjax = $this->request->is('ajax');
if (!$isAjax) {
    $this->set('headerTitle', __('Periodic summary settings'));
    $this->set('headerBreadcrumb', [
        ['label' => __('My Profile'), 'url' => '/users/view/me'],
        ['label' => __('Periodic summary'), 'url' => '/users/viewPeriodicSummary/daily'],
        __('Settings'),
    ]);
}

$settings = $this->request->data['periodic_settings'] ?? [];
// A list on the first render, the posted JSON again after a refused save
$asList = function ($value) {
    if (is_string($value)) {
        $value = json_decode($value, true);
    }
    return is_array($value) ? array_values(array_filter($value, 'is_scalar')) : [];
};
$pickedTags = $asList($settings['tags'] ?? []);
$pickedNamespaces = $asList($settings['trending_for_tags'] ?? []);
$namespaceOptions = array_values(array_unique(array_merge($pickedNamespaces, $trendNamespaces)));
$distribution = $settings['distribution'] ?? -1;
$distribution = ($distribution === '' || $distribution === null) ? -1 : (int)$distribution;

$switchTile = function ($field, $label, array $opts = []) {
    // Every key is passed: a view variable of the same name would fill a missing one
    return $this->element('genericElementsBS5/Forms/switch_tile', [
        'field' => $field,
        'label' => $label,
        'note' => $opts['note'] ?? null,
        'icon' => $opts['icon'] ?? null,
        'col' => $opts['col'] ?? null,
        'id' => $opts['id'] ?? null,
        'checked' => null,
        'disabled' => null,
        'accent' => null,
    ]);
};

echo $this->Form->create('User', [
    'id' => 'PeriodicSettingsForm',
    'url' => '/users/notificationSettings',
    'novalidate' => true,
]);
?>

<?= $this->element('genericElementsBS5/Forms/modal_header', [
    'eyebrow' => __('Periodic summary'),
    'title' => __('Summary settings'),
    'description' => __('Which digests reach your inbox, which events a summary covers and what it shows. The summary page uses the same settings.'),
    'icon' => 'fas fa-envelope-open-text',
    'titleIcon' => 'fas fa-sliders',
]) ?>

<div class="container-fluid px-4 py-4">
    <div class="d-flex flex-column gap-4">

        <!-- DIGESTS -->
        <div class="w-100 px-2">
            <?= $this->element('genericElementsBS5/Forms/section_label', [
                'label' => __('Email digests'),
            ]) ?>
            <div class="row g-2">
                <?= $switchTile('notification_daily', __('Daily digest'), [
                    'icon' => 'fas fa-calendar-day',
                    'col' => 'col-md-4',
                    'note' => __('One summary a day of the events you can see.'),
                ]) ?>
                <?= $switchTile('notification_weekly', __('Weekly digest'), [
                    'icon' => 'fas fa-calendar-week',
                    'col' => 'col-md-4',
                    'note' => __('The same summary, once a week.'),
                ]) ?>
                <?= $switchTile('notification_monthly', __('Monthly digest'), [
                    'icon' => 'fas fa-calendar-days',
                    'col' => 'col-md-4',
                    'note' => __('The same summary, once a month.'),
                ]) ?>
            </div>
        </div>

        <!-- CREATOR ORGANISATIONS -->
        <div class="w-100 px-2">
            <?= $this->element('genericElementsBS5/Forms/section_label', [
                'label' => __('Creator organisations'),
            ]) ?>
            <?= $this->element('genericElementsBS5/Forms/input_field', [
                'field' => 'periodic_settings.orgc_id',
                'type' => 'select',
                'id' => 'PeriodicSettingsOrgs',
                'icon' => 'misp-icon misp-icon-organisation misp-simple',
                'options' => $orgs,
                'inputAttrs' => [
                    'multiple' => true,
                    'data-placeholder' => __('Any organisation'),
                    'data-search' => $canSearchOrgs ? $baseurl . '/organisations/pickerSearch' : null,
                ],
            ]) ?>
            <?= $this->element('genericElementsBS5/Forms/field_hint', [
                'text' => $canSearchOrgs
                    ? __('Only the events these organisations created. Type a name to find any organisation; leave empty for all of them.')
                    : __('Only the events these organisations created; leave empty for all of them.'),
            ]) ?>
        </div>

        <!-- DISTRIBUTION -->
        <div class="w-100 px-2">
            <?= $this->element('genericElementsBS5/Forms/distribution_field', [
                'field' => 'periodic_settings.distribution',
                'id' => 'PeriodicSettingsDistribution',
                'levels' => $distributionLevels,
                'value' => $distribution,
                'keep' => -1,
                'keepTitle' => __('Any level'),
                'keepSub' => __('Every distribution level counts'),
                'keepIcon' => 'fas fa-asterisk',
                'sharingGroups' => $sharingGroups,
                'sgId' => 'PeriodicSettingsSharingGroups',
                'sgLabel' => __('Sharing groups'),
                'sgMultiple' => true,
                'sgEmpty' => __('Any sharing group'),
                'sgHint' => __('Only the events shared with these groups; leave empty for any of them.'),
            ]) ?>
        </div>

        <!-- EVENT INFO AND TAGS -->
        <div class="w-100 px-2">
            <div class="row g-3">
                <div class="col-md-5">
                    <?= $this->element('genericElementsBS5/Forms/section_label', [
                        'label' => __('Event info'),
                    ]) ?>
                    <?= $this->element('genericElementsBS5/Forms/input_field', [
                        'field' => 'periodic_settings.event_info',
                        'id' => 'PeriodicSettingsEventInfo',
                        'icon' => 'fas fa-magnifying-glass',
                        'placeholder' => __('e.g. Phishing'),
                    ]) ?>
                    <?= $this->element('genericElementsBS5/Forms/field_hint', [
                        'text' => __('Only the events whose title contains this text.'),
                    ]) ?>
                </div>
                <div class="col-md-7">
                    <?= $this->element('genericElementsBS5/Forms/section_label', [
                        'label' => __('Event tags'),
                    ]) ?>
                    <?= $this->element('genericElementsBS5/Forms/input_field', [
                        'field' => 'periodic_settings.tags',
                        'type' => 'select',
                        'id' => 'PeriodicSettingsTags',
                        'icon' => 'fas fa-tag',
                        'options' => array_combine($pickedTags, $pickedTags) ?: [],
                        'value' => $pickedTags,
                        'inputAttrs' => [
                            'multiple' => true,
                            'data-placeholder' => __('Any tag'),
                            'data-search' => $baseurl . '/tags/pickerSearch',
                        ],
                    ]) ?>
                    <?= $this->element('genericElementsBS5/Forms/field_hint', [
                        'text' => __('Only the events carrying one of these tags. Type !tlp:red to leave the events carrying a tag out.'),
                    ]) ?>
                </div>
            </div>
        </div>

        <!-- TRENDS -->
        <div class="w-100 px-2">
            <div class="row g-3">
                <div class="col-md-8">
                    <?= $this->element('genericElementsBS5/Forms/section_label', [
                        'label' => __('Trends for'),
                    ]) ?>
                    <?= $this->element('genericElementsBS5/Forms/input_field', [
                        'field' => 'periodic_settings.trending_for_tags',
                        'type' => 'select',
                        'id' => 'PeriodicSettingsTrendNamespaces',
                        'icon' => 'fas fa-arrow-trend-up',
                        'options' => array_combine($namespaceOptions, $namespaceOptions) ?: [],
                        'value' => $pickedNamespaces,
                        'inputAttrs' => [
                            'multiple' => true,
                            'data-placeholder' => __('MITRE ATT&CK techniques (default)'),
                        ],
                    ]) ?>
                    <?= $this->element('genericElementsBS5/Forms/field_hint', [
                        'text' => __('The tag namespaces whose use the summary follows from one period to the next. Empty: MITRE ATT&CK techniques.'),
                    ]) ?>
                </div>
                <div class="col-md-4">
                    <?= $this->element('genericElementsBS5/Forms/section_label', [
                        'label' => __('Earlier periods'),
                    ]) ?>
                    <?= $this->element('genericElementsBS5/Forms/input_field', [
                        'field' => 'periodic_settings.trending_period_amount',
                        'id' => 'PeriodicSettingsTrendPeriods',
                        'icon' => 'fas fa-clock-rotate-left',
                        'inputAttrs' => ['type' => 'number', 'min' => 1, 'max' => 24, 'step' => 1],
                    ]) ?>
                    <?= $this->element('genericElementsBS5/Forms/field_hint', [
                        'text' => __('How many periods before the current one the trends compare.'),
                    ]) ?>
                </div>
            </div>
        </div>

        <!-- CORRELATIONS -->
        <div class="w-100 px-2">
            <?= $this->element('genericElementsBS5/Forms/section_label', [
                'label' => __('Correlations'),
            ]) ?>
            <div class="row g-2">
                <?= $switchTile('periodic_settings.include_correlations', __('New correlations'), [
                    'id' => 'PeriodicSettingsCorrelations',
                    'icon' => 'fas fa-link',
                    'col' => 'col-12',
                    'note' => __('List the values the events share with other events when they changed during the period. The summary takes longer to build.'),
                ]) ?>
            </div>
        </div>

    </div>
</div>

<?= $this->element('genericElementsBS5/Forms/modal_footer', [
    'bleed' => true,
    'isEdit' => true,
    'hint' => __('Applies to the next digest and to the summary page.'),
    'cancel' => $isAjax ? [] : [
        'label' => __('Back to the summary'),
        'icon' => 'fas fa-arrow-left',
        'href' => $baseurl . '/users/viewPeriodicSummary/daily',
        'attrs' => [],
    ],
    'submit' => ['label' => __('Save settings'), 'icon' => 'fas fa-check'],
]) ?>

<?= $this->Form->end() ?>

<script>
(function () {
    var form = document.getElementById('PeriodicSettingsForm');
    if (!form) return;

    function esc(s) {
        var d = document.createElement('div');
        d.textContent = s == null ? '' : String(s);
        return d.innerHTML;
    }

    // A list that also searches the instance, and may take what is typed
    function searchable(el, create) {
        if (!el || el.tomselect || typeof TomSelect === 'undefined') return;
        var url = el.getAttribute('data-search');
        var config = {
            plugins: ['remove_button'],
            persist: false,
            create: create,
            createOnBlur: !!create,
            maxOptions: 200,
            hideSelected: true,
            placeholder: el.getAttribute('data-placeholder') || ''
        };
        if (url) {
            config.loadThrottle = 250;
            config.shouldLoad = function (query) { return query.trim().length >= 2; };
            config.load = function (query, callback) {
                fetch(url + '?q=' + encodeURIComponent(query.trim()), {
                    headers: { 'Accept': 'application/json', 'X-Requested-With': 'XMLHttpRequest' },
                    credentials: 'same-origin'
                })
                    .then(function (r) { return r.ok ? r.json() : []; })
                    .then(function (rows) {
                        callback((Array.isArray(rows) ? rows : []).map(function (row) {
                            return { value: String(row.value), text: row.label || String(row.value) };
                        }));
                    })
                    .catch(function () { callback(); });
            };
        }
        new TomSelect(el, config);
    }

    function boot() {
        searchable(document.getElementById('PeriodicSettingsOrgs'), false);
        searchable(document.getElementById('PeriodicSettingsTags'), function (input) {
            input = input.trim();
            return input === '' ? false : { value: input, text: input };
        });
        searchable(document.getElementById('PeriodicSettingsTrendNamespaces'), function (input) {
            input = input.trim().replace(/[:="]+$/, '');
            return input === '' ? false : { value: input, text: input };
        });
        // The sharing groups' list, which the shared distribution field leaves to the page
        if (typeof initTomSelect === 'function') { initTomSelect(form); }
    }
    if (document.readyState === 'loading') {
        document.addEventListener('DOMContentLoaded', boot);
    } else {
        boot();
    }
})();
</script>
