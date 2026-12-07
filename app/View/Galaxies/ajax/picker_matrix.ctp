<?php
/**
 * The galaxy picker's matrix (index-filter-browser.js in matrix view): one
 * tab, every technique a pick target; the browser paints the picks.
 *
 * $matrix, $inlineTabs and $tabIndex as GalaxiesController::pickerMatrix()
 * sets them.
 */
?>
<?= $this->element('GalaxyMatrix/full', [
    'matrix' => $matrix,
    'lightIcon' => 'misp-icon misp-icon-attribute misp-simple',
    'loneTab' => false,
    'pick' => true,
    'inlineTabs' => $inlineTabs,
]) ?>
<?php if ($tabIndex !== null): ?>
<script type="application/json" data-mx-tab-index><?= json_encode($tabIndex, JSON_HEX_TAG | JSON_HEX_AMP) ?></script>
<?php endif; ?>
