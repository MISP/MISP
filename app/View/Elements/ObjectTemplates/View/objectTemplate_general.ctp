<?php
$objectTemplate = $data['ObjectTemplate'] ?? [];
$organisation = $data['Organisation'] ?? [];
$creator = $data['User'] ?? [];
$requirements = is_array($objectTemplate['requirements'] ?? null) ? $objectTemplate['requirements'] : [];
$requiredBy = $requiredBy ?? [];
$installedVersion = (int)($objectTemplate['version'] ?? 0);

$labelClass = 'text-body-secondary text-uppercase fw-bold';
$labelStyle = 'font-size:.7rem;';
$tileStyle = 'width:1.75rem;height:1.75rem;';

$requirementGroups = [
    'required' => [__('Required'), __('Every one of these must be filled'), 'danger'],
    'requiredOneOf' => [__('At least one of'), __('One of these is enough'), 'warning'],
];

$flags = [
    [
        'on' => !empty($objectTemplate['active']),
        'colour' => 'success',
        'icon' => 'fas fa-power-off',
        'label' => [__('Active'), __('Inactive')],
        'sub' => [__('Offered when adding an object'), __('Not offered when adding an object')],
    ],
    [
        'on' => !empty($objectTemplate['fixed']),
        'colour' => 'primary',
        'icon' => 'fas fa-box',
        'label' => [__('Library'), __('Custom')],
        'sub' => [__('Installed from the misp-objects library'), __('Created on this instance')],
    ],
];
?>
<div class="card mb-3 shadow-sm" data-tour="object-template-general">
    <div class="card-body py-2 d-flex flex-column gap-3">

        <div>
            <?= $this->element('genericElementsBS5/Cards/description', [
                'text' => $objectTemplate['description'] ?? '',
                'label' => __('Object template'),
                'icon' => 'misp-icon misp-icon-object misp-simple',
                'iconStyle' => 'color:rgb(var(--bs-object-rgb));',
                'tint' => 'rgb(var(--bs-object-rgb))',
                'end' => '<span class="badge rounded-pill bg-primary-subtle text-primary-emphasis border border-primary-subtle">v' . h((int)($objectTemplate['version'] ?? 0)) . '</span>',
            ]) ?>
        </div>

        <?php if (!empty(array_intersect_key($requirements, $requirementGroups))): ?>
            <div>
                <div class="<?= $labelClass ?> mb-1" style="<?= $labelStyle ?>"><?= __('Requirements') ?></div>
                <div class="d-flex flex-column gap-2">
                    <?php foreach ($requirementGroups as $group => list($label, $gloss, $colour)): ?>
                        <?php if (empty($requirements[$group])): continue; endif; ?>
                        <div class="d-flex flex-column flex-md-row gap-1 gap-md-3">
                            <div class="flex-shrink-0" style="width:9rem;">
                                <div class="small fw-semibold text-<?= $colour ?>-emphasis"><?= h($label) ?></div>
                                <div class="text-body-secondary" style="font-size:.75rem;"><?= h($gloss) ?></div>
                            </div>
                            <div class="d-flex flex-wrap align-items-center gap-1 min-w-0">
                                <?php foreach ((array)$requirements[$group] as $relation): ?>
                                    <span class="badge rounded-pill fw-normal font-monospace bg-<?= $colour ?>-subtle text-<?= $colour ?>-emphasis border border-<?= $colour ?>-subtle">
                                        <?= h($relation) ?>
                                    </span>
                                <?php endforeach; ?>
                            </div>
                        </div>
                    <?php endforeach; ?>
                </div>
            </div>
        <?php endif; ?>

        <?php if (empty($requiredBy)): ?>
            <div>
                <div class="<?= $labelClass ?> mb-1" style="<?= $labelStyle ?>"><?= __('Required by') ?></div>
                <div class="small text-body-tertiary fst-italic">
                    <i class="fas fa-layer-group opacity-50 me-1"></i><?= __('No event template depends on it.') ?>
                </div>
            </div>
        <?php else: ?>
            <div>
                <div class="<?= $labelClass ?> mb-1" style="<?= $labelStyle ?>"><?= __('Required by') ?></div>
                <div class="d-flex flex-column flex-md-row gap-1 gap-md-3">
                    <div class="flex-shrink-0" style="width:9rem;">
                        <div class="small fw-semibold text-body-emphasis"><?= h(__n('%s event template', '%s event templates', count($requiredBy), count($requiredBy))) ?></div>
                        <div class="text-body-secondary" style="font-size:.75rem;"><?= __('Their forms add this object') ?></div>
                    </div>
                    <div class="d-flex flex-wrap align-items-center gap-1 min-w-0">
                        <?php foreach ($requiredBy as $dependent): ?>
                            <?php $tooOld = $dependent['minimum_version'] > $installedVersion; ?>
                            <a class="badge rounded-pill fw-normal text-decoration-none border <?= $tooOld
                                ? 'bg-warning-subtle text-warning-emphasis border-warning-subtle'
                                : 'bg-body-tertiary text-body-emphasis' ?>"
                               href="<?= h($baseurl . '/event_templates/view/' . $dependent['id']) ?>"
                               title="<?= h($tooOld
                                   ? __('Needs version %s or later; version %s is installed', $dependent['minimum_version'], $installedVersion)
                                   : __('Needs version %s or later', $dependent['minimum_version'])) ?>">
                                <i class="fas <?= $tooOld ? 'fa-triangle-exclamation' : 'fa-layer-group opacity-50' ?> me-1"></i><?= h($dependent['name']) ?><?php if ($tooOld): ?> · v<?= h($dependent['minimum_version']) ?>+<?php endif; ?>
                            </a>
                        <?php endforeach; ?>
                    </div>
                </div>
            </div>
        <?php endif; ?>

        <div>
            <div class="<?= $labelClass ?> mb-1" style="<?= $labelStyle ?>"><?= __('Settings') ?></div>
            <div class="d-flex flex-wrap row-gap-2 column-gap-3">
                <?php foreach ($flags as $flag): ?>
                    <?php $state = $flag['on'] ? 0 : 1; ?>
                    <div class="d-flex align-items-center gap-2 min-w-0<?= $flag['on'] ? '' : ' opacity-75' ?>" style="flex:1 1 13rem;">
                        <span class="d-inline-flex align-items-center justify-content-center flex-shrink-0 rounded-3 <?= $flag['on']
                            ? 'bg-' . $flag['colour'] . '-subtle text-' . $flag['colour'] . '-emphasis'
                            : 'bg-body-secondary text-body-secondary' ?>"
                              style="<?= $tileStyle ?>">
                            <i class="<?= h($flag['icon']) ?>"></i>
                        </span>
                        <div class="min-w-0">
                            <div class="fw-semibold lh-sm<?= $flag['on'] ? '' : ' text-body-secondary' ?>"><?= h($flag['label'][$state]) ?></div>
                            <div class="small text-body-secondary text-truncate" title="<?= h($flag['sub'][$state]) ?>"><?= h($flag['sub'][$state]) ?></div>
                        </div>
                    </div>
                <?php endforeach; ?>
                <?php if (!empty($organisation['name'])): ?>
                    <div class="d-flex align-items-center gap-2 min-w-0" style="flex:1 1 13rem;">
                        <span class="d-inline-flex align-items-center justify-content-center flex-shrink-0 rounded-3 border bg-body-tertiary overflow-hidden"
                              style="<?= $tileStyle ?>">
                            <?= $this->OrgImg->getOrgLogoV2($organisation, 20, false)
                                ?: '<i class="fas fa-building text-body-secondary"></i>' ?>
                        </span>
                        <div class="min-w-0">
                            <a class="d-block fw-semibold lh-sm text-truncate text-decoration-none"
                               href="<?= h($baseurl . '/organisations/view/' . $organisation['id']) ?>"><?= h($organisation['name']) ?></a>
                            <div class="small text-body-secondary text-truncate">
                                <?= !empty($objectTemplate['fixed']) ? __('Installed by') : __('Created by') ?><?php if (!empty($creator['email'])): ?> &middot; <?= h($creator['email']) ?><?php endif; ?>
                            </div>
                        </div>
                    </div>
                <?php endif; ?>
            </div>
        </div>

    </div>
</div>
