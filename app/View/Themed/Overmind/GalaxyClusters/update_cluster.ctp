<?php
$clusterUrl = $baseurl . '/galaxy_clusters/view/' . $id;
$updateUrl = $baseurl . '/galaxy_clusters/updateCluster/' . $id;
$this->set('headerTitle', __('Merge updates from parent cluster'));
$this->set('headerDescription', h($cluster['GalaxyCluster']['value']));
$this->set('headerBreadcrumb', [
    ['label' => __('Galaxies'), 'url' => '/galaxies'],
    ['label' => __('Clusters'), 'url' => '/galaxies/view/' . (int)$galaxy_id . '#tab-clusters'],
    ['label' => $cluster['GalaxyCluster']['value'], 'url' => '/galaxy_clusters/view/' . (int)$id],
    __('Merge from parent'),
]);

$elementGroups = [
    [
        'title' => __('Parent cluster elements'),
        'version' => __('Available parent version: %s', $parentVersion),
        'elements' => $parentElements,
    ],
    [
        'title' => __('Current cluster elements'),
        'version' => __('Current parent version: %s', $forkVersion),
        'elements' => $clusterElements,
    ],
];
?>
<div class="container-fluid pb-4">
    <?php if (!$newVersionAvailable): ?>
        <div class="alert alert-warning" role="status"><?= h(__('No new version available')) ?></div>
        <a class="btn btn-outline-secondary" href="<?= h($clusterUrl) ?>"><?= h(__('Back to cluster')) ?></a>
    <?php else: ?>
        <div class="row g-3 mb-3">
            <?php foreach ($elementGroups as $group): ?>
                <section class="col-12 col-lg-6">
                    <div class="card h-100 shadow-sm">
                        <div class="card-header">
                            <h2 class="h6 mb-1"><?= h($group['title']) ?></h2>
                            <div class="small text-body-secondary"><?= h($group['version']) ?></div>
                        </div>
                        <?php if (empty($group['elements'])): ?>
                            <div class="card-body text-body-secondary"><?= h(__('No cluster element')) ?></div>
                        <?php else: ?>
                            <div class="table-responsive">
                                <table class="table table-sm table-striped mb-0">
                                    <thead>
                                        <tr>
                                            <th scope="col"><?= h(__('Key')) ?></th>
                                            <th scope="col"><?= h(__('Value')) ?></th>
                                        </tr>
                                    </thead>
                                    <tbody>
                                        <?php foreach ($group['elements'] as $element): ?>
                                            <tr>
                                                <td class="text-break"><?= h($element['key']) ?></td>
                                                <td class="text-break"><?= h($element['value']) ?></td>
                                            </tr>
                                        <?php endforeach; ?>
                                    </tbody>
                                </table>
                            </div>
                        <?php endif; ?>
                    </div>
                </section>
            <?php endforeach; ?>
        </div>

        <?= $this->Form->create('GalaxyCluster', ['url' => $updateUrl]) ?>
        <?php if (empty($missingElements)): ?>
            <div class="alert alert-info" role="status">
                <?= h(__('There are no new elements to be added from the parent cluster')) ?>
            </div>
        <?php else: ?>
            <section class="card shadow-sm mb-3">
                <div class="card-header">
                    <h2 class="h6 mb-0"><?= h(__('Select parent elements to import')) ?></h2>
                </div>
                <div class="table-responsive">
                    <table class="table table-sm table-striped align-middle mb-0">
                        <thead>
                            <tr>
                                <th scope="col"><?= h(__('Key')) ?></th>
                                <th scope="col"><?= h(__('Value')) ?></th>
                                <th scope="col"><?= h(__('Import')) ?></th>
                            </tr>
                        </thead>
                        <tbody>
                            <?php foreach ($missingElements as $index => $element): ?>
                                <?php $checkboxId = 'GalaxyClusterMergeElement-' . $index; ?>
                                <tr>
                                    <td class="text-break"><?= h($element['key']) ?></td>
                                    <td class="text-break"><?= h($element['value']) ?></td>
                                    <td>
                                        <?= $this->Form->checkbox('element-' . $index, [
                                            'id' => $checkboxId,
                                            'class' => 'form-check-input m-0',
                                            'value' => json_encode($element),
                                            'checked' => true,
                                        ]) ?>
                                        <label class="visually-hidden" for="<?= h($checkboxId) ?>">
                                            <?= h(__('Import %s: %s', $element['key'], $element['value'])) ?>
                                        </label>
                                    </td>
                                </tr>
                            <?php endforeach; ?>
                        </tbody>
                    </table>
                </div>
            </section>
        <?php endif; ?>
        <div class="d-flex flex-wrap gap-2">
            <?= $this->Form->button(__('Update'), ['class' => 'btn btn-primary', 'type' => 'submit']) ?>
            <a class="btn btn-outline-secondary" href="<?= h($clusterUrl) ?>"><?= h(__('Cancel')) ?></a>
        </div>
        <?= $this->Form->end() ?>
    <?php endif; ?>
</div>
