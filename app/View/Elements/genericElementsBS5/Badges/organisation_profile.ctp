<?php
/*
 * An organisation's sector and type in a table cell, as one "Sector · Type"
 * line (org-tile.css .org-profile), a dash when neither is set.
 *
 *   $profile  array  'sector', 'type'
 */
$parts = array_filter([
    trim((string)($profile['sector'] ?? '')),
    trim((string)($profile['type'] ?? '')),
], 'strlen');
if (empty($parts)) {
    echo '<span class="text-body-tertiary">&mdash;</span>';
    return;
}
?>
<span class="org-profile"><i class="fas fa-industry"></i><?= h(implode(' · ', $parts)) ?></span>
