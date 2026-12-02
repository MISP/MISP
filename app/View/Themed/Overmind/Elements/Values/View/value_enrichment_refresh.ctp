<?php
/**
 * The Enrichment tab's status line and Findings rows, read again from the
 * store after a run. Lazily loaded from ValuesController::viewEnrichmentFindings.
 *
 * @var array $valueIntelligence `value`, `enrichment`, `findings`
 */
?>
<div data-vp-ef-fresh>
    <div data-vp-e-status><?= $this->element('Values/View/value_enrichment_status', array(
        'modules' => $valueIntelligence['enrichment']['modules'],
    )) ?></div>
    <?= $this->element('Values/View/value_enrichment_findings', array(
        'value' => $valueIntelligence['value'],
        'findings' => $valueIntelligence['findings'],
    )) ?>
</div>
