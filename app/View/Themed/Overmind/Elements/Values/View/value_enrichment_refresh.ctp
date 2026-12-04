<?php
/**
 * The Enrichment tab's status line, Findings rows, timeline and Summary,
 * read again from the store after a run. Lazily loaded from
 * ValuesController::viewEnrichmentFindings.
 *
 * @var array $valueIntelligence `value`, `enrichment`, `findings`,
 *     `timeline`, `summary`, `readout`
 */
$summary = $valueIntelligence['summary'];
?>
<div data-vp-ef-fresh>
    <div data-vp-e-status><?= $this->element('Values/View/value_enrichment_status', array(
        'modules' => $valueIntelligence['enrichment']['modules'],
    )) ?></div>
    <?= $this->element('Values/View/value_enrichment_findings', array(
        'value' => $valueIntelligence['value'],
        'findings' => $valueIntelligence['findings'],
    )) ?>
    <?= $this->element('Values/View/value_enrichment_summary', array(
        'value' => $valueIntelligence['value'],
        'timeline' => $valueIntelligence['timeline'],
        'summary' => $summary,
        'readout' => $valueIntelligence['readout'],
    )) ?>
</div>
