<?php
/**
 * The Enrichment tab's module list under Sources: one entry per module (its
 * state dot, description, last answer, whether the profile preselected it),
 * then the modules the profile names that an administrator turned off.
 *
 * The entry opens the module on the right. Its checkbox and the Run above
 * stay hidden: they hold the selection the header's module control shows
 * and changes. value-intelligence.js keeps the dot, the state and the counts.
 *
 * @var array $enrichment
 * @var bool $canRun
 * @var string $noRun
 */
App::uses('ValueEnrichmentTool', 'Tools/ValueIntelligence');
$modules = $enrichment['modules'];
$picked = array();
if (!empty($enrichment['profile']['selected'])) {
    foreach ($enrichment['profile']['selected'] as $entry) {
        $picked[$entry['name']] = $entry['type'];
    }
}
$turnedOff = array();
foreach (isset($enrichment['profile']['conditions']) ? $enrichment['profile']['conditions'] : array() as $condition) {
    if ($condition['id'] === 'module.disabled' && !empty($condition['module'])) {
        $turnedOff[] = $condition['module'];
    }
}
$chosen = count($picked);
?>
<div class="vp-e-rail">
    <?php // Sticks under the page header while a long answer scrolls by. ?>
    <div class="vp-e-railinner">
    <div class="vp-e-railhead d-none">
        <label class="vp-e-selall">
            <input type="checkbox" class="form-check-input" data-vp-e-select-all
                   <?= $chosen > 0 && $chosen === count($modules) ? 'checked' : '' ?>
                   <?= $canRun ? '' : 'disabled' ?>
                   aria-label="<?= h(__('Select every module')) ?>">
            <span><span data-vp-e-picked><?= h($chosen) ?></span> <?= h(sprintf(__('of %d selected'), count($modules))) ?></span>
        </label>
        <button type="button" class="btn btn-sm <?= $canRun ? 'btn-primary' : 'btn-outline-secondary disabled' ?> vp-e-runsel"
                <?= ($canRun && $chosen > 0) ? '' : 'disabled' ?>
                <?= $canRun ? '' : 'title="' . h($noRun) . '"' ?>
                data-vp-e-run-selected>
            <i class="fas fa-play" data-vp-e-icon aria-hidden="true"></i>
            <span data-vp-e-label><?= h(__('Run')) ?> (<span data-vp-e-runcount><?= h($chosen) ?></span>)</span>
        </button>
    </div>

    <?php foreach ($modules as $module): ?>
        <?php
        $mine = isset($picked[$module['name']]);
        $runType = $mine ? $picked[$module['name']] : $module['type'];
        $stored = isset($module['stored']) ? $module['stored'] : null;
        $inFlight = $stored !== null && !$stored['held'];
        $look = $stored === null
            ? array('dot' => 'vp-e-dot-none', 'cls' => '', 'label' => __('never asked'))
            : ValueEnrichmentTool::storedLook($stored['state']);
        ?>
        <div class="vp-e-railrow" data-vp-e-row="<?= h($module['name']) ?>"
             data-vp-e-st="<?= h($stored === null ? 'never' : $stored['state']) ?>"
             data-vp-e-topics="<?= h(json_encode($module['topics'] ?? array())) ?>">
            <label class="vp-e-selbox d-none">
                <input type="checkbox" class="form-check-input"
                       data-vp-e-select="<?= h($module['name']) ?>"
                       data-vp-e-seltype="<?= h($runType) ?>"
                       <?= $mine ? 'checked' : '' ?>
                       <?= $canRun ? '' : 'disabled' ?>
                       aria-label="<?= h(sprintf(__('Select %s'), $module['name'])) ?>">
            </label>
            <button type="button" class="vp-e-railbody" data-vp-e-pick="<?= h($module['name']) ?>" aria-pressed="false">
                <span class="vp-e-railrow-name">
                    <span class="vp-e-dot <?= $look['dot'] ?>" data-vp-e-dot></span>
                    <span class="vp-e-railrow-label"><?= h($module['name']) ?></span>
                    <span class="vp-e-railrow-n d-none" data-vp-e-count></span>
                </span>
                <?php if (!empty($module['description'])): ?>
                    <span class="vp-e-railrow-desc" title="<?= h($module['description']) ?>"><?= h($module['description']) ?></span>
                <?php endif; ?>
                <span class="vp-e-railrow-foot">
                    <span class="vp-e-railrow-state<?= $look['cls'] === '' ? '' : ' ' . $look['cls'] ?>" data-vp-e-state>
                        <?= h($look['label']) ?><?php if ($stored !== null && !$inFlight): ?><?= $stored['state'] === 'ok' ? ' ' : ' · ' ?><?=
                            $this->element('Values/View/value_enrichment_age', array('askedAge' => $stored['age'])) ?><?php endif; ?>
                    </span>
                    <?php if ($mine): ?>
                        <span class="vp-e-railrow-mine" title="<?= h(__('Preselected by your Analyst Profile. Nothing runs until you press Run.')) ?>"><?= h(__('profile')) ?></span>
                    <?php endif; ?>
                </span>
            </button>
        </div>
    <?php endforeach; ?>

    <?php if (!empty($turnedOff)): ?>
        <div class="vp-e-railoff">
            <i class="fas fa-toggle-off" aria-hidden="true"></i>
            <span><?= h(__('Also in your profile, turned off by an administrator:')) ?>
                <?= implode(', ', array_map(function ($name) {
                    return '<span class="font-monospace">' . h($name) . '</span>';
                }, $turnedOff)) ?></span>
        </div>
    <?php endif; ?>
    </div>
</div>
