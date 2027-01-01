<?php
/*
 * The overview's Context card: the event's labels sorted into rows.
 * `readOnly` draws it for an event held elsewhere, with nothing to edit
 * or open.
 */
$readOnly = !empty($readOnly);
$eventId = (int)($event['Event']['id'] ?? 0);
$tagOf = function (array $item) {
    return $item['kind'] === 'cluster'
        ? [(int)($item['cluster']['tag_id'] ?? 0), $item['cluster']['tag_name'] ?? null]
        : [(int)($item['tag']['Tag']['id'] ?? 0), $item['tag']['Tag']['name'] ?? null];
};
$mark = function (array $item) use ($tagOf) {
    $source = $item['kind'] === 'cluster' ? $item['cluster'] : $item['tag'];
    $source['_eo_level'] = $item['level'];
    $source['_eo_count'] = (int)$item['count'];
    list($source['_eo_tag_id'], $source['_eo_tag_name']) = $tagOf($item);
    return $source;
};
$isConfidence = function (array $item) {
    return in_array($item['key'] ?? null, ['admiralty-scale', 'estimative-language'], true);
};
$rows['confidence'] = array_values(array_filter($rows['classification'], $isConfidence));
$rows['classification'] = array_values(array_filter(
    $rows['classification'],
    function (array $item) use ($isConfidence) {
        return !$isConfidence($item);
    }
));
$inObjects = $inObjects ?? [];
// Opens the tab most of the carriers sit in, filtered to the label.
$onIndicators = function ($count, $only, $tagId, $tagName) use ($inObjects, $readOnly) {
    $label = $only
        ? __n('Only on %s indicator', 'Only on %s indicators', $count, $count)
        : __n('Also on %s indicator', 'Also on %s indicators', $count, $count);
    $inner = '<i class="misp-icon misp-icon-attribute misp-simple"></i>' . h(__('on %s', $count));
    if (empty($tagName) || $readOnly) {
        return sprintf('<span class="eo-on%s" title="%s">%s</span>', $only ? ' is-only' : '', h($label), $inner);
    }
    return sprintf(
        '<button type="button" class="eo-on%s" data-eo-filter-tags="%s" data-eo-filter-tab="%s" title="%s">%s</button>',
        $only ? ' is-only' : '',
        h($tagName),
        ($inObjects[$tagId] ?? 0) * 2 >= $count ? 'objects' : 'attributes',
        h($label . ' · ' . __('show them')),
        $inner
    );
};
$origin = function (array $source) {
    if (empty($source['event_id'])) {
        return '';
    }
    return $this->element('Events/View/extension_origin', [
        'event_id' => $source['event_id'],
        'compact' => true,
        'only_foreign' => true,
        'class' => 'eo-origin',
    ]);
};
$chipOptions = [
    'searchUrl' => '',
    'unitClass' => function ($source) {
        return ($source['_eo_level'] ?? '') === 'indicators' ? 'eo-ind' : '';
    },
    'suffix' => function ($source) use ($origin, $onIndicators) {
        $count = (int)($source['_eo_count'] ?? 0);
        if ($count === 0) {
            return $origin($source);
        }
        return $origin($source) . $onIndicators(
            $count,
            ($source['_eo_level'] ?? '') === 'indicators',
            $source['_eo_tag_id'] ?? 0,
            $source['_eo_tag_name'] ?? null
        );
    },
];
$tags = function (array $items) use ($mark) {
    $out = [];
    foreach ($items as $item) {
        if ($item['kind'] === 'tag') {
            $out[] = $mark($item);
        }
    }
    return $out;
};
$clusters = function (array $items) use ($mark) {
    $out = [];
    foreach ($items as $item) {
        if ($item['kind'] === 'cluster') {
            $out[] = $mark($item);
        } elseif ($item['kind'] === 'unheld') {
            $out[] = [
                'value' => $item['name'],
                'galaxy' => $item['galaxy']['name'] ?? $item['key'],
                'galaxy_id' => $item['galaxy']['id'] ?? null,
                'icon' => $item['galaxy']['icon'] ?? null,
                'tag_id' => $item['tag']['Tag']['id'] ?? null,
                'description' => __('Cluster not available here'),
                '_eo_level' => $item['level'],
                '_eo_count' => (int)$item['count'],
                '_eo_tag_id' => (int)($item['tag']['Tag']['id'] ?? 0),
                '_eo_tag_name' => $item['tag']['Tag']['name'] ?? null,
            ];
        }
    }
    return $out;
};
$techniques = function (array $items) use ($baseurl, $origin, $tagOf, $onIndicators) {
    ob_start();
    echo '<ul class="eo-techniques">';
    foreach ($items as $item) {
        $cluster = $item['cluster'];
        $only = $item['level'] === 'indicators';
        $href = !empty($cluster['id']) ? $baseurl . '/galaxy_clusters/view/' . (int)$cluster['id'] : null;
        printf(
            '<li class="%s" title="%s">%s<span class="eo-tech-id">%s</span><span class="eo-tech-name">%s</span>%s%s%s</li>',
            $only ? 'eo-ind' : '',
            h($cluster['value']),
            $href ? '<a href="' . h($href) . '">' : '<span>',
            h($item['technique'] ?? ''),
            h(EventContextTool::techniqueName($cluster)),
            $href ? '</a>' : '</span>',
            $origin($cluster),
            $item['count'] > 0
                ? $onIndicators((int)$item['count'], $only, ...$tagOf($item))
                : ''
        );
    }
    echo '</ul>';
    return ob_get_clean();
};
$byGalaxy = function (array $items) use ($baseurl, $techniques) {
    ob_start();
    foreach (EventContextTool::byGalaxy($items) as $group) {
        $galaxy = $group['galaxy'];
        $icon = empty($galaxy['icon']) ? '' : sprintf(
            '<i class="%s fa-%s" aria-hidden="true"></i>',
            h(FontAwesomeHelper::findNamespace($galaxy['icon'])),
            h($galaxy['icon'])
        );
        $name = empty($galaxy['id'])
            ? '<span>' . h($galaxy['name']) . '</span>'
            : sprintf('<a href="%s">%s</a>', h($baseurl . '/galaxies/view/' . (int)$galaxy['id']), h($galaxy['name']));
        printf(
            '<section class="eo-tech-group"><h6 class="eo-tech-galaxy">%s%s<small>%s</small></h6>%s</section>',
            $icon,
            $name,
            count($group['items']),
            $techniques($group['items'])
        );
    }
    return ob_get_clean();
};

$tagCount = 0;
$clusterCount = 0;
foreach (['attribution', 'behaviour', 'classification', 'confidence', 'clusters', 'mitigation'] as $row) {
    foreach ($rows[$row] as $item) {
        if ($item['kind'] === 'tag') {
            $tagCount++;
        } elseif ($item['kind'] !== 'absent') {
            $clusterCount++;
        }
    }
}
$labelCount = $tagCount + $clusterCount;
$mayModifyTags = !$readOnly && ($this->Acl->canModifyTag($event, true) || !empty($isSiteAdmin));
// Anyone who may add at least a local tag may accept AI suggestions.
$aiTagsUrl = !$readOnly && Configure::read('Plugin.AI_services_enable')
    && $this->Acl->canModifyTag($event, true)
    && $this->Acl->canAccess('events', 'aiRecommendTags')
    ? $baseurl . '/events/aiRecommendTags/' . $eventId
    : null;
$editTags = $baseurl . '/events/editEventTags/' . $eventId;
$editClusters = $baseurl . '/events/editEventGalaxies/' . $eventId;
// Empty, every row shows what it will hold and where that comes from.
$skeleton = $labelCount === 0;
$sources = [
    'galaxy' => [__('Galaxy'), 'var(--bs-galaxy)', $editClusters],
    'tags' => [__('Tags'), 'var(--bs-tag)', $editTags],
];
$hint = function ($text, $source) use ($skeleton, $sources, $mayModifyTags) {
    if (!$skeleton) {
        return '';
    }
    list($label, $tone, $url) = $sources[$source];
    $from = $mayModifyTags
        ? sprintf('<button type="button" class="eo-hint-from" style="--eo-from:%s;" onclick="openModal(\'%s\', \'xl\')">%s</button>', $tone, h($url), h($label))
        : sprintf('<b class="eo-hint-from" style="--eo-from:%s;">%s</b>', $tone, h($label));
    return sprintf('<span class="eo-hint">%s · %s</span>', h($text), $from);
};
$ghost = function ($icon, $text, $hintText, $source) use ($hint) {
    return sprintf('<span class="eo-none"><i class="%s"></i>%s</span>', $icon, h($text))
        . $hint($hintText, $source);
};
$pinnedAbsent = function (array $items) {
    $out = '';
    foreach ($items as $item) {
        if ($item['kind'] === 'absent') {
            $out .= sprintf(
                '<span class="eo-absent" title="%s"><i class="fas fa-thumbtack"></i>%s <em>%s</em></span>',
                h(__('Pinned by your analyst profile, not on this event')),
                h($item['key']),
                h(__('not set'))
            );
        }
    }
    return $out;
};
$hasIndicatorOnly = false;
foreach ($rows as $items) {
    foreach ((array)$items as $item) {
        if (($item['level'] ?? '') === 'indicators') {
            $hasIndicatorOnly = true;
        }
    }
}
?>
<div class="eo-context">
    <div class="eo-card-head">
        <div class="misp-icon-tile eo-tile" style="--tile:#b3639f;--tile-bg:color-mix(in srgb, #b3639f 12%, transparent);">
            <i class="fas fa-compass"></i>
        </div>
        <div class="min-w-0 me-auto">
            <div class="eo-card-title"><?= __('Context') ?></div>
            <div class="eo-card-sub">
                <?= h(__n('%s tag', '%s tags', $tagCount, $tagCount)) ?>
                · <?= h(__n('%s galaxy cluster', '%s galaxy clusters', $clusterCount, $clusterCount)) ?>
            </div>
        </div>
        <?php if ($labelCount > 0): ?>
            <div class="input-group input-group-sm eo-filter">
                <span class="input-group-text border-end-0"><i class="fas fa-search text-muted small"></i></span>
                <input type="search" class="form-control border-start-0 ps-0" data-eo-label-filter
                       placeholder="<?= h(__('Filter labels…')) ?>" aria-label="<?= h(__('Filter labels')) ?>" autocomplete="off">
            </div>
        <?php endif; ?>
        <?php if ($mayModifyTags || $aiTagsUrl !== null): ?>
            <div class="d-flex gap-1 flex-shrink-0">
                <div class="dropdown">
                    <button type="button" class="btn btn-sm btn-outline-tag dropdown-toggle d-inline-flex align-items-center gap-1" data-bs-toggle="dropdown" aria-expanded="false">
                        <i class="misp-icon misp-icon-tag misp-simple"></i><?= __('Tags') ?>
                    </button>
                    <ul class="dropdown-menu dropdown-menu-end">
                        <?php if ($mayModifyTags): ?>
                            <li>
                                <button type="button" class="dropdown-item d-flex align-items-center gap-2" data-tour="event-tags-edit"
                                        onclick="openModal('<?= h($editTags) ?>', 'xl')">
                                    <i class="fas fa-pen-to-square"></i><?= __('Edit Tags') ?>
                                </button>
                            </li>
                            <li>
                                <button type="button" class="dropdown-item d-flex align-items-center gap-2" data-tour="event-tags-relationships"
                                        onclick="openModal('<?= h($baseurl . '/events/editEventTagRelationships/' . $eventId) ?>', 'xl')"
                                        title="<?= h(__('Set how this event relates to its tags')) ?>">
                                    <i class="fas fa-diagram-project"></i><?= __('Relationships') ?>
                                </button>
                            </li>
                        <?php endif; ?>
                        <?php if ($aiTagsUrl !== null): ?>
                            <?php if ($mayModifyTags): ?><li><hr class="dropdown-divider"></li><?php endif; ?>
                            <li>
                                <button type="button" class="dropdown-item d-flex align-items-center gap-2" data-tour="event-tags-ai"
                                        onclick="openModal('<?= h($aiTagsUrl) ?>', 'lg')">
                                    <i class="fas fa-robot"></i><?= __('Recommend with AI') ?>
                                </button>
                            </li>
                        <?php endif; ?>
                    </ul>
                </div>
                <div class="dropdown">
                    <button type="button" class="btn btn-sm btn-outline-galaxy dropdown-toggle d-inline-flex align-items-center gap-1" data-bs-toggle="dropdown" aria-expanded="false">
                        <i class="misp-icon misp-icon-galaxy misp-simple"></i><?= __('Galaxy') ?>
                    </button>
                    <ul class="dropdown-menu dropdown-menu-end">
                        <?php if ($mayModifyTags): ?>
                            <li>
                                <button type="button" class="dropdown-item d-flex align-items-center gap-2" data-tour="event-galaxies-edit"
                                        onclick="openModal('<?= h($editClusters) ?>', 'xl')">
                                    <i class="fas fa-pen-to-square"></i><?= __('Edit Galaxy Clusters') ?>
                                </button>
                            </li>
                            <li>
                                <button type="button" class="dropdown-item d-flex align-items-center gap-2" data-tour="event-galaxies-relationships"
                                        onclick="openModal('<?= h($baseurl . '/events/editEventGalaxyRelationships/' . $eventId) ?>', 'xl')"
                                        title="<?= h(__('Set how this event relates to its clusters')) ?>">
                                    <i class="fas fa-diagram-project"></i><?= __('Relationships') ?>
                                </button>
                            </li>
                        <?php endif; ?>
                        <?php if ($aiTagsUrl !== null): ?>
                            <?php if ($mayModifyTags): ?><li><hr class="dropdown-divider"></li><?php endif; ?>
                            <li>
                                <button type="button" class="dropdown-item d-flex align-items-center gap-2"
                                        onclick="openModal('<?= h($aiTagsUrl) ?>', 'lg')">
                                    <i class="fas fa-robot"></i><?= __('Recommend with AI') ?>
                                </button>
                            </li>
                        <?php endif; ?>
                    </ul>
                </div>
            </div>
        <?php endif; ?>
    </div>

    <?php
    $conflicts = [];
    foreach (['global' => 'fas fa-globe', 'local' => 'fas fa-user'] as $scope => $scopeIcon) {
        foreach ($tagConflicts[$scope] ?? [] as $conflict) {
            $conflict['icon'] = $scopeIcon;
            $conflict['scope'] = $scope === 'local' ? __('Local tags') : __('Global tags');
            $conflicts[] = $conflict;
        }
    }
    ?>
    <?php if (!empty($conflicts) || !empty($missingTaxonomies)): ?>
        <div class="eo-tag-warnings" role="alert">
            <?php foreach ($conflicts as $conflict): ?>
                <div class="eo-tag-warning">
                    <i class="fas fa-triangle-exclamation"></i>
                    <div class="min-w-0 eo-note-body">
                        <?php $taxonomyId = $conflict['taxonomy']['Taxonomy']['id'] ?? null; ?>
                        <span class="fw-semibold"><?= h($conflict['conflict']) ?></span>
                        <span class="eo-muted small" title="<?= h($conflict['scope']) ?>"><i class="<?= $conflict['icon'] ?>"></i></span>
                        <div class="eo-tag-warning-tags">
                            <?php foreach ($conflict['tags'] as $tagName): ?>
                                <code><?= h($tagName) ?></code>
                            <?php endforeach; ?>
                            <?php if ($taxonomyId): ?>
                                <a href="<?= h($baseurl . '/taxonomies/view/' . (int)$taxonomyId) ?>" class="small"><?= __('View taxonomy') ?></a>
                            <?php endif; ?>
                        </div>
                    </div>
                </div>
            <?php endforeach; ?>
            <?php if (!empty($missingTaxonomies)): ?>
                <div class="eo-tag-warning">
                    <i class="fas fa-tags"></i>
                    <div class="min-w-0 eo-note-body">
                        <span class="fw-semibold"><?= __n('Missing a required taxonomy', 'Missing required taxonomies', count($missingTaxonomies)) ?></span>
                        <div class="eo-tag-warning-tags">
                            <?php foreach ($missingTaxonomies as $namespace): ?>
                                <code><?= h($namespace) ?></code>
                            <?php endforeach; ?>
                        </div>
                    </div>
                </div>
            <?php endif; ?>
        </div>
    <?php endif; ?>

    <dl class="eo-rows">
        <dt><?= __('Attribution') ?></dt>
        <dd<?= $skeleton ? ' class="eo-skeleton"' : '' ?>>
            <?php if (empty($rows['attribution'])): ?>
                <?= $ghost('fas fa-user-secret', __('None stated'), __('Threat actor, intrusion set'), 'galaxy') ?>
            <?php else: ?>
                <?= $this->TagChip->clusters($clusters($rows['attribution']), $chipOptions) ?>
            <?php endif; ?>
        </dd>

        <?php if (!empty($rows['behaviour'])): ?>
            <dt><?= __('Behaviour') ?><small><?= h(__n('%s technique', '%s techniques', count($rows['behaviour']), count($rows['behaviour']))) ?></small></dt>
            <dd><?= $byGalaxy($rows['behaviour']) ?></dd>
        <?php elseif ($skeleton): ?>
            <dt><?= __('Behaviour') ?></dt>
            <dd class="eo-skeleton"><?= $ghost('fas fa-crosshairs', __('No technique'), __('ATT&CK techniques'), 'galaxy') ?></dd>
        <?php endif; ?>

        <?php if (!empty($rows['classification']) || !empty($rows['clusters'])): ?>
            <dt><?= __('Classification') ?></dt>
            <dd>
                <div class="eo-chips">
                    <?= $pinnedAbsent($rows['classification']) ?>
                    <?= $this->TagChip->collection($tags($rows['classification']), $chipOptions) ?>
                    <?php if (!empty($rows['clusters'])): ?>
                        <?= $this->TagChip->clusters($clusters($rows['clusters']), $chipOptions) ?>
                    <?php endif; ?>
                    <?= $hint(__('Incident type and other taxonomies'), 'tags') ?>
                </div>
            </dd>
        <?php elseif ($skeleton): ?>
            <dt><?= __('Classification') ?></dt>
            <dd class="eo-skeleton"><?= $ghost('fas fa-tags', __('No tag'), __('Incident type and other taxonomies'), 'tags') ?></dd>
        <?php endif; ?>

        <?php if (!empty($rows['confidence'])): ?>
            <dt><?= __('Confidence') ?></dt>
            <dd>
                <div class="eo-chips">
                    <?= $pinnedAbsent($rows['confidence']) ?>
                    <?= $this->TagChip->collection($tags($rows['confidence']), $chipOptions) ?>
                    <?= $hint(__('Source reliability, likelihood'), 'tags') ?>
                </div>
            </dd>
        <?php elseif ($skeleton): ?>
            <dt><?= __('Confidence') ?></dt>
            <dd class="eo-skeleton"><?= $ghost('fas fa-gauge', __('None stated'), __('Source reliability, likelihood'), 'tags') ?></dd>
        <?php endif; ?>

        <?php if (!empty($rows['mitigation'])): ?>
            <dt><?= __('Mitigation') ?></dt>
            <dd><?= $byGalaxy($rows['mitigation']) ?></dd>
        <?php elseif ($skeleton): ?>
            <dt><?= __('Mitigation') ?></dt>
            <dd class="eo-skeleton"><?= $ghost('fas fa-shield-halved', __('None'), __('Courses of action'), 'galaxy') ?></dd>
        <?php endif; ?>
    </dl>

    <?php if (empty($rolledUp)): ?>
        <div class="eo-rollup">
            <span class="eo-muted small"><?= __('Labels found on the indicators are not included yet — this event is large.') ?></span>
            <button type="button" class="btn btn-sm btn-outline-secondary" data-eo-rollup="<?= h($baseurl . '/events/viewEventContext/' . $eventId . ($extensionSuffix ?? '') . '/rollup:1') ?>">
                <?= __('Include them') ?>
            </button>
        </div>
    <?php endif; ?>

    <?php if ($hasIndicatorOnly || !empty($profileName)): ?>
        <div class="eo-card-foot">
            <?php if ($hasIndicatorOnly): ?>
                <span class="eo-legend"><span class="eo-legend-swatch"></span><?= __('only on indicators') ?></span>
            <?php endif; ?>
            <?php if (!empty($profileName)): ?>
                <?php
                $profileLink = !empty($profileId)
                    ? sprintf('<a href="%s" title="%s">%s</a>', h($baseurl . '/analystProfiles/view/' . (int)$profileId), h(__('Open your analyst profile')), h($profileName))
                    : h($profileName);
                ?>
                <span class="eo-profile" title="<?= h(__('The tags and galaxies it pins are listed first.')) ?>">
                    <i class="fas fa-user-gear"></i>
                    <span><?= __('Seen through your %s analyst profile', $profileLink) ?></span>
                    <a href="<?= h($baseurl . '/analystProfiles/index') ?>" class="eo-profile-change" title="<?= h(__('Change profile')) ?>" aria-label="<?= h(__('Change profile')) ?>"><i class="fas fa-sliders"></i></a>
                </span>
            <?php endif; ?>
        </div>
    <?php endif; ?>
</div>
