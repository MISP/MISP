<?php
/*
 * Who provided a taxonomy, drawn as every index draws an organisation
 * (Badges/organisation): MISP when its library ships the namespace,
 * otherwise the organisation that imported it, or this instance's host
 * organisation when no record says which one did. Reads $taxonomyFacts, set
 * by TaxonomiesController::index().
 */
$facts = ($taxonomyFacts ?? [])[(int)Hash::get($row, 'Taxonomy.id')] ?? null;
if ($facts === null) {
    return;
}

if ($facts['shipped'] !== null) {
    // No local record: the name finds the MISP logo, as for MISP's generic organisation
    $badge = [
        'org' => ['name' => 'MISP'],
        'orgTitle' => __('Shipped with MISP, updated from the MISP taxonomy library'),
    ];
} elseif (!empty($facts['importer']) && !empty($facts['importer_known'])) {
    $badge = [
        'org' => $facts['importer'],
        'orgTitle' => __('Imported by %s', $facts['importer']['name']),
    ];
} elseif (!empty($facts['importer'])) {
    $badge = [
        'org' => $facts['importer'],
        'orgTitle' => __('Imported on this instance (%s); no record says which organisation imported it', $facts['importer']['name']),
    ];
} else {
    $badge = [
        'orgName' => __('This instance'),
        'orgTitle' => __('Imported on this instance; no record says which organisation imported it'),
    ];
}
echo $this->element('genericElementsBS5/Badges/organisation', $badge);
