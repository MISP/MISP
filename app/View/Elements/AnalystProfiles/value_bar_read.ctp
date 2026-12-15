<?php
/**
 * The three readings the profile gives the value tried, beside the box
 * that picked it (value_bar.ctp). The preview of an open edit draws the
 * same element with the saved profile's reading as `$was`.
 *
 * @var array $bench
 * @var string $benched
 * @var array $profile
 * @var array|null $was The saved profile's reading, while an edit is open
 */
App::uses('ValueEnrichmentBreakdownTool', 'Tools/ValueIntelligence');
App::uses('ValueLean', 'Tools/ValueIntelligence');

$axes = $bench['detail']['axes'];
$verdict = $bench['verdict'] ?? null;
$was = isset($was) ? $was : null;
$asserted = $verdict !== null && ($verdict['lean'] ?? 'none') !== 'none';
?>
<div class="ap-vbar-read" data-ap-vbar-read>
    <?php if ($verdict !== null && !$asserted): ?>
        <?php
        // Nothing to read: said once, with what each axis is missing.
        $tooCommon = ($verdict['relevance']['reason'] ?? null) === 'rows_not_read';
        $wasAsserted = $was !== null && ($was['lean'] ?? 'none') !== 'none';
        ?>
        <div class="ap-vbar-none">
            <span class="ap-vbar-none-ico" aria-hidden="true"><i class="fas fa-magnifying-glass"></i></span>
            <div class="ap-vbar-none-t">
                <b><?= h(sprintf(__('Nothing asserted about %s'), $benched)) ?></b>
                <span class="ap-vbar-none-facts">
                    <span title="<?= h(__('No organisation called it a threat or harmless.')) ?>"><i class="ap-axis-split" aria-hidden="true"></i><?= h(__('No votes')) ?></span>
                    <span title="<?= h(__('No signal fired, so there is no signal strength.')) ?>"><i class="fas fa-signal" aria-hidden="true"></i><?= h(__('Not scored')) ?></span>
                    <span title="<?= h($tooCommon
                        ? __('Too common for MISP to read its rows, so no clock runs.')
                        : __('Nothing is recorded, so no clock runs.')) ?>"><i class="fas fa-hourglass-half" aria-hidden="true"></i><?= h($tooCommon
                        ? __('Too common to read')
                        : __('Nothing recorded')) ?></span>
                </span>
                <?php if ($wasAsserted): ?>
                    <span class="ap-vbar-none-was">
                        <span class="ap-pv-was"><?= h(sprintf(__('Saved: %1$s, signal strength %2$s'),
                            ValueLean::label($was['lean']), $was['signal_strength'] ?? '—')) ?></span>
                    </span>
                <?php endif; ?>
            </div>
        </div>
    <?php elseif ($verdict !== null): ?>
        <?php // The value page's own three axes, drawn small: the same element, the same reading. ?>
        <div class="ap-vbar-axes">
            <?= $this->element('Values/View/value_verdict_axes', array(
                'verdict' => $verdict,
                'was' => $was,
            )) ?>
        </div>
        <div class="ap-vbar-ebd">
            <?= $this->element('Values/View/value_enrichment_breakdown_button', array(
                'value' => $benched,
                'counted' => ValueEnrichmentBreakdownTool::countedIn($verdict),
                'profileId' => $profile['id'],
            )) ?>
        </div>
    <?php else: ?>
        <span class="ap-vbar-ax">
            <span class="k"><?= h(__('lean')) ?></span>
            <b><?= h($axes['lean']['after'] === null ? __('none') : $axes['lean']['after']) ?></b>
        </span>
        <span class="ap-vbar-ax">
            <span class="k"><?= h(__('signal strength')) ?></span>
            <b class="num"><?= h($axes['signal_strength']['after']) ?></b>
            <span class="pill t-plain"><?= h($axes['band']['after']) ?></span>
        </span>
        <span class="ap-vbar-ax">
            <span class="k"><?= h(__('relevance')) ?></span>
            <b><?= h($axes['relevance']['after'] === null
                ? __('no clock')
                : (($axes['relevance']['label'] ?? '') !== ''
                    ? $axes['relevance']['label']
                    : $axes['relevance']['after'])) ?></b>
        </span>
    <?php endif; ?>
</div>
