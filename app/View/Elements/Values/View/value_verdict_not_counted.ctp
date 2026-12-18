<?php
/**
 * What the profile deliberately set aside.
 *
 * A signal silently dropped looks the same as a signal nobody found, so
 * the exclusions are listed with the reason for each. Distinct from the
 * unresolved band in the argument card: those are splits that could
 * still fall either way, these were never going to count.
 *
 * @var array $valueIntelligence
 */
$verdict = $valueIntelligence['verdict'];
$notCounted = $verdict['not_counted'] ?? array();

/*
 * A `policy` entry is the analyst's own decision, so it is the one
 * kind that can say where the decision lives — turning *"why doesn't
 * this count?"* into a click. The link needs the profile that made the
 * call, so it appears only when the assessment names one.
 */
$profileId = $verdict['profile_id'] ?? null;
$value = $valueIntelligence['value'] ?? null;
$linkWords = array(
    'exclusions' => __('the rule that set it aside'),
    'signals' => __('the setting that set it aside'),
    'reference' => __('grade this module'),
);
// Where a set-aside note's decision lives; exclusion notes name no setting.
$settingOf = function (array $item) {
    if (($item['reason'] ?? null) !== 'policy') {
        return null;
    }
    if (isset($item['setting']['section'])) {
        return $item['setting'];
    }
    return ($item['source'] ?? null) === 'exclusion'
        ? array('section' => 'exclusions')
        : null;
};
?>
<?php if (!empty($notCounted)): ?>
    <div class="card shadow-sm mb-3 vp-panel vp-aside">

        <div class="vp-aside-head">
            <i class="fas fa-eye-slash"
               style="color: var(--bs-secondary-color);"></i>
            <span class="vp-aside-title"><?= __('Not counted') ?></span>
        </div>

        <div class="p-3 d-flex flex-column vp-notcounted">
            <?php foreach ($notCounted as $item): ?>
                <div class="vp-notcounted-item">
                    <strong><?= h($item['title']) ?></strong>
                    — <?= h($item['note']) ?>
                    <?php
                    $setting = $profileId === null ? null : $settingOf($item);
                    if ($setting !== null
                        && isset($linkWords[$setting['section']])):
                        $query = array('section' => $setting['section']);
                        if (!empty($setting['item'])) {
                            $query['item'] = $setting['item'];
                        }
                        if ($value !== null) {
                            $query['value'] = $value;
                        }
                    ?>
                        <a href="<?= $this->Html->url(array(
                            'controller' => 'analystProfiles',
                            'action' => 'view',
                            $profileId,
                            '?' => $query,
                        )) ?>"><?= h($linkWords[$setting['section']]) ?></a>
                    <?php endif; ?>
                </div>
            <?php endforeach; ?>
        </div>

    </div>
<?php endif; ?>
