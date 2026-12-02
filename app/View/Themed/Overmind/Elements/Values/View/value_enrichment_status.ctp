<?php
/**
 * The Enrichment tab's status line: what answered, what failed, how old the
 * oldest answer is. Modules never asked are not failures.
 *
 * @var array $modules Catalogue rows carrying `stored`
 */
$answered = $failed = 0;
$oldest = null;
foreach ($modules as $module) {
    $stored = isset($module['stored']) ? $module['stored'] : null;
    if ($stored === null || empty($stored['held'])) {
        continue;
    }
    if (in_array($stored['state'], array('ok', 'silent'), true)) {
        $answered++;
        $oldest = $oldest === null ? (int)$stored['age'] : max($oldest, (int)$stored['age']);
    } elseif (in_array($stored['state'], array('error', 'timeout', 'refused', 'unreachable'), true)) {
        $failed++;
    }
}
?>
<?php if ($answered === 0 && $failed === 0): ?>
    <span><?= h(__('No answers yet')) ?></span>
<?php else: ?>
    <span class="vp-e-status-main"><?= h(sprintf(
        __('%1$s of %2$s answered'),
        number_format($answered),
        number_format(count($modules))
    )) ?></span>
    <?php if ($failed > 0): ?>
        <span class="vp-e-status-bad"><?= h(sprintf(
            __n('%s failed', '%s failed', $failed),
            number_format($failed)
        )) ?></span>
    <?php endif; ?>
    <?php if ($oldest !== null): ?>
        <span><?= h(__('oldest answer')) ?>
            <?= $this->element('Values/View/value_enrichment_age', array('askedAge' => $oldest)) ?></span>
    <?php endif; ?>
<?php endif; ?>
