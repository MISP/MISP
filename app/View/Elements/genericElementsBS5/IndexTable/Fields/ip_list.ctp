<?php
/*
 * A list of IP addresses as the auth keys card draws them: monospace chips,
 * the ones past `limit` folded into a +N chip. Drawn by the AuthKeyProfile
 * helper (authkeys-index.css).
 *
 * Expected:
 *   $field['data_path'] => path to the list
 * Optional:
 *   $field['chip_class'] => is-allowed or is-seen (default)
 *   $field['limit']      => chips shown before the +N one (default 3)
 *   $field['empty']      => text when the list is empty
 *   $field['empty_icon'] => its glyph
 */
$ak = $this->AuthKeyProfile;
$ips = Hash::get($row, $field['data_path']);
if (!is_array($ips)) {
    $ips = preg_split('/[\r\n,]+/', trim((string)$ips), -1, PREG_SPLIT_NO_EMPTY);
}
$ips = $ak->ips($ips);

if (empty($ips)) {
    printf(
        '<span class="dk-none">%s%s</span>',
        empty($field['empty_icon']) ? '' : '<i class="' . h($field['empty_icon']) . '" aria-hidden="true"></i> ',
        h($field['empty'] ?? '—')
    );
    return;
}
?>
<span class="akk-ip-cell" title="<?= h(implode("\n", $ips)) ?>"><?= $ak->ipChips($ips, $field['chip_class'] ?? 'is-seen', $field['limit'] ?? 3) ?></span>
