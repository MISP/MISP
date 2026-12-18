<?php
/*
 * cluster_value.ctp
 *
 * Renders a galaxy cluster summary: distribution + published badges, the value,
 * a truncated description and a "forked from" indicator.
 *
 * Expected:
 * $field['data_path']       => path to the cluster array (e.g. 'GalaxyCluster',
 *                              'SourceCluster', 'TargetCluster').
 * $field['url']             => optional link template for the value (supports %id%).
 * $field['hide_description'] => optional bool, hide the description line.
 * $field['chip']            => optional bool, the value as a cluster chip, for a
 *                              column referencing another cluster.
 * $field['badges']          => optional bool (default true), the distribution and
 *                              published badges before the value in a table.
 */
$basePath = $field['data_path'];
$cluster = Hash::extract($row, $basePath);

if (empty($cluster)) {
    return;
}

$isCard = isset($viewMode) && $viewMode === 'card';

// Optional link on the value.
$valueHtml = h($cluster['value'] ?? '');
if (!empty($field['url']) && !empty($cluster['id'])) {
    $valueHtml = '<a href="' . h(str_replace('%id%', h($cluster['id']), $field['url']))
        . '" class="text-decoration-none">' . $valueHtml . '</a>';
} elseif (!empty($viewUrl)) {
    $valueHtml = '<a href="' . h($viewUrl) . '" class="link-body-emphasis link-underline-opacity-0 link-underline-opacity-100-hover">'
        . $valueHtml . '</a>';
}

// A "forked from" parent is only available when the controller attaches it.
$parent = $cluster['extended_from']['GalaxyCluster'] ?? null;

if (!empty($field['chip'])) {
    $valueHtml = $this->TagChip->cluster($cluster);
}
?>

<div class="d-flex flex-column">
    <div class="d-flex align-items-center gap-2 flex-wrap mb-0">
        <?php if (!$isCard && ($field['badges'] ?? true)):
            echo $this->element(
                '/genericElementsBS5/IndexTable/Fields/distribution',
                [
                    'row' => $row,
                    'field' => [
                        'data_path' => $basePath . '.distribution',
                        'display' => 'short'
                    ]
                ]
            );
            echo $this->element(
                '/genericElementsBS5/IndexTable/Fields/published',
                [
                    'row' => $row,
                    'field' => ['data_path' => $basePath . '.published']
                ]
            );
        endif; ?>

        <?php if (!empty($field['chip'])): ?>
            <?= $valueHtml ?>
        <?php else: ?>
            <p class="mb-0 fw-semibold" style ="font-size: 1.2em;">
                <?= $valueHtml ?>
            </p>
        <?php endif; ?>
    </div>
    <?php if (empty($field['hide_description'])): ?>
        <?= $this->element('genericElementsBS5/Badges/comment', ['comment' => $cluster['description'] ?? '']) ?>
    <?php endif; ?>

    <!-- Fork indicator: shown when the parent cluster info is attached -->
    <?php if (!empty($parent['id'])): ?>
        <div class="mt-1 d-flex align-items-center gap-1 small text-muted"
             title="<?= __('This cluster is forked from another cluster') ?>">
            <i class="fas fa-code-branch"></i>
            <?= __('Forked from') ?>
            <?= $this->TagChip->cluster($cluster['extended_from']) ?>
        </div>
    <?php endif; ?>
</div>
