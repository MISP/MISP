<?php
/**
 * The Enrichment tab's Summary body: the readout, the timeline's data and
 * its mount, then every answer drawn together, one widget per topic, and
 * a line for what no widget draws.
 *
 * @var string $value
 * @var array $timeline From ValueEnrichmentTimelineTool::build
 * @var array $summary `shapes`, `undrawn`, `textOnly`, `answered`
 * @var array|null $readout From ValueEnrichmentReadoutTool::build
 */
$findLabel = __('View in Findings');
$readout = isset($readout) ? $readout : null;
$agreement = $readout['agreement'] ?? array();
$counted = (array)($readout['counted'] ?? array());
?>
<div class="vp-e-sum" data-vp-e-summary
     data-vp-e-answered="<?= (int)$summary['answered'] ?>"
     data-vp-e-sumtitle="<?= h($summary['answered'] === 0
        ? __('No answers yet')
        : sprintf(
            __n('Answer from %s module', 'Answers from %s modules', $summary['answered']),
            number_format($summary['answered'])
        )) ?>">
    <?= $this->element('Values/View/value_enrichment_readout', array(
        'readout' => $readout,
        'shapes' => $summary['shapes'],
    )) ?>
    <div class="vp-ek-root" data-vp-ek-root></div>
    <div class="vp-etl" data-vp-etl>
        <script type="application/json" data-vp-etl-data><?= json_encode(
            array('value' => $value) + $timeline,
            JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_HEX_TAG | JSON_HEX_AMP
        ) ?></script>
        <div class="vp-etl-root" data-vp-etl-root></div>
    </div>

    <?php if (!empty($summary['shapes'])): ?>
        <div class="vp-e-allgrid" data-vp-e-sumgrid>
            <?php foreach ($summary['shapes'] as $shape): ?>
                <?php
                $end = '<span class="vp-e-sumsrc" title="' . h(__('Modules that returned what this widget draws')) . '">'
                    . h(implode(' · ', $shape['modules'])) . '</span>';
                if ($shape['topic'] !== null) {
                    $end .= '<button type="button" class="vp-e-allopen" data-vp-e-topicfind="'
                        . h($shape['topic']) . '">' . h($findLabel) . '</button>';
                }
                $more = '';
                if (!empty($readout['shape']) && $readout['shape']['topic'] === $shape['topic']) {
                    $more .= $this->element('Values/View/value_enrichment_readout_shape', array(
                        'shape' => $readout['shape'],
                    ));
                }
                $more .= $this->element('Values/View/value_enrichment_assessed', array(
                    'lines' => array_values(array_filter($counted, function ($line) use ($shape) {
                        return ($line['shape'] ?? null) === $shape['shape'];
                    })),
                ));
                ?>
                <?= $this->element('Values/View/value_enrichment_shape', array(
                    'shape' => $shape,
                    'nameEnd' => isset($agreement[$shape['shape']])
                        ? $this->element('Values/View/value_enrichment_readout_mark', array(
                            'agreement' => $agreement[$shape['shape']],
                        ))
                        : '',
                    'headEnd' => $end,
                    'headMore' => trim($more),
                )) ?>
            <?php endforeach; ?>
        </div>
    <?php endif; ?>

    <?php if (!empty($summary['undrawn']) || !empty($summary['textOnly'])): ?>
        <div class="vp-e-sumrest">
            <?php if (!empty($summary['undrawn'])): ?>
                <div class="vp-e-sumline">
                    <span class="vp-e-sumline-l"><?= h(__('No widget for')) ?></span>
                    <?php foreach ($summary['undrawn'] as $topic): ?>
                        <button type="button" class="vp-e-sumchip" data-vp-e-topicfind="<?= h($topic['id']) ?>"
                                title="<?= h($findLabel) ?>">
                            <span><?= h($topic['label']) ?></span>
                            <span class="vp-e-sumchip-n"><?= h(number_format($topic['total'])) ?></span>
                        </button>
                    <?php endforeach; ?>
                </div>
            <?php endif; ?>
            <?php if (!empty($summary['textOnly'])): ?>
                <div class="vp-e-sumline">
                    <span class="vp-e-sumline-l"><?= h(__('Answered in text only')) ?></span>
                    <?php foreach ($summary['textOnly'] as $module): ?>
                        <button type="button" class="vp-e-sumchip" data-vp-e-findings="<?= h($module) ?>"
                                title="<?= h(__('Read it in Sources')) ?>">
                            <span><?= h($module) ?></span>
                        </button>
                    <?php endforeach; ?>
                </div>
            <?php endif; ?>
        </div>
    <?php endif; ?>
</div>
