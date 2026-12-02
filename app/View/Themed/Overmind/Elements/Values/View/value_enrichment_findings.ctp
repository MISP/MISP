<?php
/**
 * The Findings rows as data, drawn by value-findings.js: one row per object
 * returned, across modules, grouped by topic.
 *
 * @var string $value
 * @var array $findings From ValueFindingsTool::build
 */
?>
<script type="application/json" data-vp-ef-data><?= json_encode(array(
    'value' => $value,
    'total' => $findings['total'],
    'topics' => $findings['topics'],
    'modules' => $findings['modules'],
    'rows' => $findings['rows'],
), JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_HEX_TAG | JSON_HEX_AMP) ?></script>
