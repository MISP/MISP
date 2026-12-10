<?php
/*
 * The organisation behind an item a library may ship (galaxies, clusters):
 * MISP when the library ships it, otherwise its creator organisation, both
 * drawn by Badges/organisation.
 *
 *   $field['data_path']     Hash path to the creator org (id, uuid, name)
 *   $field['library_path']  Hash path to the item's shipped flag
 *   $field['library_title'] a shipped item's tooltip
 *   $field['org_title']     the creator's tooltip, %s its name
 */
if (!empty($field['library_path']) && !empty(Hash::get($row, $field['library_path']))) {
    // No local record: the name finds the MISP logo, as for MISP's generic organisation
    echo $this->element('genericElementsBS5/Badges/organisation', [
        'org' => ['name' => 'MISP'],
        'orgTitle' => $field['library_title'] ?? __('Shipped with MISP'),
    ]);
    return;
}
$org = (array)Hash::get($row, $field['data_path']);
echo $this->element('genericElementsBS5/Badges/organisation', [
    'org' => $org,
    'orgTitle' => sprintf($field['org_title'] ?? __('Created by %s'), $org['name'] ?? ''),
]);
