<?php
/*
 * An organisation's nationality in a table cell: its flag and name
 * (org-tile.css .org-country), a dash when it is not set.
 *
 *   $profile  array  'nationality', 'country_code' (ISO 3166-1 alpha-2 or null)
 */
$nationality = trim((string)($profile['nationality'] ?? ''));
if ($nationality === '') {
    echo '<span class="text-body-tertiary">&mdash;</span>';
    return;
}
$code = $profile['country_code'] ?? null;
?>
<span class="org-country">
    <?= empty($code) ? '<i class="fas fa-flag text-body-tertiary"></i>' : $this->Icon->countryFlag($code, $nationality) ?>
    <?= h($nationality) ?>
</span>
