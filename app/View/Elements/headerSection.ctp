<?php
$breadcrumb = '';
$unclickableControllers = ['pages'];
if (!empty($currentController)) {
    $middleUrl = null;
    if ($currentController === 'galaxy_clusters') {
        $currentController = 'galaxies';
        $middle = 'clusters';
        if (!empty($galaxy_id)) {
            $middleUrl = $this->Html->url(
                '/galaxies/view/' . (int)$galaxy_id
            ) . '#tab-clusters';
        }
    }
    $controllerUrl = $this->Html->url('/' . $currentController);
    $controllerAction = 'index';
    // No index at these roots: lead to the page the navbar opens first.
    $controllerRoots = [
        'correlations' => 'top',
        'api' => 'openapi',
    ];
    if (isset($controllerRoots[$currentController])) {
        $controllerAction = $controllerRoots[$currentController];
        $controllerUrl = $this->Html->url('/' . $currentController . '/' . $controllerAction);
    }
    if ($currentController === 'users') {
        $controllerAction = 'admin_index';
        $controllerUrl = $this->Html->url('/admin/users');
    }
    $controllerLinked = !in_array($currentController, $unclickableControllers);
    if ($controllerLinked) {
        try {
            $controllerLinked = $this->Acl->canAccess($currentController, $controllerAction);
        } catch (RuntimeException | InvalidArgumentException $e) {
            // no user or no ACL entry to check against: keep the link
        }
    }
    $breadcrumb = ucfirst(h($currentController));
    if ($controllerLinked) {
        $breadcrumb = '<a href="' . $controllerUrl . '" '
            . 'class="text-muted text-decoration-none breadcrumb-controller-link">'
            . $breadcrumb . '</a>';
    }
    if (!empty($currentAction)) {
        if (empty($middle)) {
            $breadcrumb .= ' > ' . ucfirst(h($currentAction));
        } else {
            $middleCrumb = ucfirst(h($middle));
            if (!empty($middleUrl)) {
                $middleCrumb = '<a href="' . h($middleUrl) . '" '
                    . 'class="text-muted text-decoration-none breadcrumb-controller-link">'
                    . $middleCrumb . '</a>';
            }
            $breadcrumb .= ' > ' . $middleCrumb . ' > ' . ucfirst(h($currentAction));
        }
    }
}

// `headerBreadcrumb` lets a page state its own crumb, for pages whose
// controller/action pair does not name what the page is about. A string is
// plain text and points nowhere; an array is one segment per trail step,
// either a bare label or `['label' => ..., 'url' => ...]`, and a segment
// carrying a url becomes the way back to it.
$renderBreadcrumbSegment = function ($segment) {
    if (!is_array($segment)) {
        return h($segment);
    }
    $label = h(isset($segment['label']) ? $segment['label'] : '');
    if ($label === '' || empty($segment['url'])) {
        return $label;
    }
    return '<a href="' . h($this->Html->url($segment['url'])) . '" '
        . 'class="text-muted text-decoration-none breadcrumb-controller-link">'
        . $label . '</a>';
};
if (!empty($headerBreadcrumb)) {
    if (is_array($headerBreadcrumb)) {
        $segments = array_filter(
            array_map($renderBreadcrumbSegment, $headerBreadcrumb),
            function ($rendered) {
                return $rendered !== '';
            }
        );
        $breadcrumb = implode(' > ', $segments);
    } else {
        $breadcrumb = h($headerBreadcrumb);
    }
}

// `headerTitleHtml` lets a view supply pre-built, already-escaped title markup
$title = isset($headerTitleHtml)
    ? $headerTitleHtml
    : (isset($headerTitle)
        ? h($headerTitle)
        : (isset($currentController) ? ucfirst(h($currentController)) : ''));

$paginatorCount = null;
try {
    $paginatorParams = $this->Paginator->params();
    if (isset($paginatorParams['count'])) {
        $paginatorCount = (int)$paginatorParams['count'];
    }
} catch (Exception $e) {
    // no paginator on this page
}
$totalCount = $headerCount ?? $paginatorCount;

// Compact count formatting (1,4K, ...)
// Count prefixed with "+" to denote an estimate.
$abbreviateCount = function ($num) {
    $num = (int)$num;
    if ($num < 1000) {
        return (string)$num;
    }
    foreach ([['T', 1e12], ['B', 1e9], ['M', 1e6], ['K', 1e3]] as [$suffix, $scale]) {
        if ($num >= $scale) {
            $v = floor($num / $scale * 10) / 10; // one decimal, truncated
            $s = rtrim(rtrim(number_format($v, 1, ',', ''), '0'), ',');
            return $s . $suffix;
        }
    }
    return (string)$num;
};

$countDisplay = null;
if (isset($headerCountText)) {
    $countDisplay = $headerCountText;
} elseif (isset($headerCountApprox)) {
    $n = $headerCount ?? $paginatorCount;
    if ($n !== null && $n < PHP_INT_MAX) {
        $countDisplay = ($headerCountApprox ? '+' : '') . $abbreviateCount($n);
    }
} elseif ($totalCount !== null && $totalCount < PHP_INT_MAX) {
    $countDisplay = number_format($totalCount, 0, ',', ' ');
}

/*
 * `$headerDescription` is plain text, escaped here; `$headerDescriptionHtml` is
 * markup the view built itself (its data already escaped), printed as given and
 * winning for the same line. Each is a string or, like an action's 'tab', one
 * line per view_layout tab: ['' => shown when the active tab has none of its
 * own, '<tab id>' => ...].
 */
$asLines = function ($value) {
    return is_array($value) ? $value : ['' => $value];
};
$headerDescriptions = [];
foreach ($asLines($headerDescription ?? null) as $tabId => $text) {
    if ($text !== null && $text !== '') {
        $headerDescriptions[$tabId] = h($text);
    }
}
foreach ($asLines($headerDescriptionHtml ?? null) as $tabId => $html) {
    if ($html !== null && $html !== '') {
        $headerDescriptions[$tabId] = $html;
    }
}

// `$headerIdentity` is the page's record; its id/uuid pill leads every description line,
// followed by the dates of `$headerTimestamps`.
$identityHtml = empty($headerIdentity) ? '' : trim($this->element(
    'genericElementsBS5/Badges/identity_pill',
    ['id' => $headerIdentity['id'] ?? null, 'uuid' => $headerIdentity['uuid'] ?? null]
));
$identityHtml .= empty($headerTimestamps) ? '' : trim($this->element(
    'genericElementsBS5/Badges/timestamp_pill',
    ['record' => $headerTimestamps]
));
if ($identityHtml !== '') {
    foreach ($headerDescriptions as $tabId => $text) {
        $headerDescriptions[$tabId] = '<span class="d-inline-flex align-items-center gap-3 flex-wrap">'
            . $identityHtml . '<span>' . $text . '</span></span>';
    }
    if (!isset($headerDescriptions[''])) {
        $headerDescriptions[''] = '<span class="d-inline-flex align-items-center gap-3 flex-wrap">'
            . $identityHtml . '</span>';
    }
}
$headerDescriptionTabbed = count(array_diff_key($headerDescriptions, ['' => true])) > 0;

/*
 * ==============================================================
 * Header action strip
 * ==============================================================
 *
 * Each entry of `$headerActions`:
 *   'type'       navigate (plain link) | action (POST, optional confirm)
 *                | modal (openModal) | dropdown (explicitly grouped)
 *                | html (a control of its own, 'html' printed as given)
 *   'label'      button text
 *   'icon'       Font Awesome name, without the `fa-` prefix
 *   'url'        link target / POST target / modal source
 *   'onClick'    name of a JS function; takes over from the type's own
 *                click behaviour, the type then only decides the styling
 *   'confirm'    confirmation message (type action)
 *   'modal'      type action only: POST in the background and show the
 *                answer in the modal; a redirect is followed as a navigation
 *   'size'       modal size (type modal, or action with 'modal')
 *   'class'      whole button class, replaces the type default
 *   'id'         id of the rendered control
 *   'title'      native tooltip
 *   'download'   file name to save the link target as (type navigate)
 *   'tab'        only shown while that view_layout tab is active
 *   'primary'    this one keeps a button when its type is grouped
 *   'standalone' never folded into its type's group
 *   'group'      folded into another type's group instead (navigate |
 *                action | modal): it takes that group's style and keeps
 *                its own behaviour
 *   'children'   type dropdown only, same shape + ['type' => 'divider']
 *   'attributes' more attributes of the rendered control, name => value
 *
 * Several actions sharing a behaviour (and a tab) collapse into a single
 * split button carrying that behaviour's style, so the strip never grows
 * past one control per behaviour. The last declared action of the group —
 * the rightmost button before collapsing, in practice the page's primary
 * call to action — stays the button; the others move under the attached
 * caret. Flag another one 'primary' to pick it instead.
 *
 * A page can override the grouping per behaviour:
 *
 *   $this->set('headerActionGroups', [
 *       'modal' => ['mode' => 'dropdown', 'label' => __('Create')],
 *   ]);
 *
 * mode: split (default) | dropdown (one labelled menu holding every
 * action) | none (no grouping, one button each as before).
 */
$headerActionTypes = [
    'navigate' => [
        'class' => 'btn btn-outline-dark',
        'label' => __('Navigate'),
        'icon' => 'compass',
    ],
    'action' => [
        'class' => 'btn btn-outline-primary',
        'label' => __('Operations'),
        'icon' => 'gears',
    ],
    'modal' => [
        'class' => 'btn btn-primary',
        'label' => __('Actions'),
        'icon' => 'bolt',
    ],
];

$headerActionAttributes = function (array $attributes) {
    $out = '';
    foreach ($attributes as $name => $value) {
        if ($value === null || $value === false || $value === '') {
            continue;
        }
        $out .= ' ' . $name . '="' . h($value) . '"';
    }
    return $out;
};


$headerActionItemClass = function ($class) {
    $kept = array_filter(
        preg_split('/\s+/', trim((string)$class)),
        function ($token) {
            return $token !== '' && $token !== 'btn'
                && strpos($token, 'btn-') !== 0;
        }
    );
    return trim('dropdown-item ' . implode(' ', $kept));
};

$headerActionOnClick = function (array $action) {
    if (!empty($action['onClick'])) {
        return 'event.preventDefault(); ' . $action['onClick'] . '();';
    }
    if (($action['type'] ?? '') === 'modal' && !empty($action['url'])) {
        return 'event.preventDefault(); openModal(\'' . $action['url'] . '\''
            . (empty($action['size'])
                ? ''
                : ', \'' . $action['size'] . '\'')
            . ');';
    }
    return null;
};

/**
 * Renders one action, as a standalone button or as a dropdown entry.
 * $options: asItem, class (style override), extraClass, skipTab.
 */
$renderHeaderAction = function (array $action, array $options = []) use (
    $headerActionTypes,
    $headerActionAttributes,
    $headerActionItemClass,
    $headerActionOnClick
) {
    $type = $action['type'] ?? 'navigate';
    if (!empty($options['asItem'])) {
        $class = $headerActionItemClass($action['class'] ?? '');
    } else {
        $class = ($options['class'] ?? $action['class']
                ?? $headerActionTypes[$type]['class'] ?? 'btn btn-outline-dark')
            . ' fw-semibold d-flex align-items-center gap-2';
    }
    if (!empty($options['extraClass'])) {
        $class .= ' ' . $options['extraClass'];
    }
    $tab = (!empty($action['tab']) && empty($options['skipTab']))
        ? $action['tab']
        : null;
    if ($tab !== null) {
        $class .= ' d-none';
    }
    $icon = empty($action['icon'])
        ? ''
        : '<i class="fas fa-' . h($action['icon'])
            . (empty($options['asItem']) ? '' : ' me-2') . '"></i>';
    $label = h($action['label'] ?? '');
    $href = $action['url'] ?? '#';
    $onClick = $headerActionOnClick($action + ['type' => $type]);

    if ($type === 'action' && empty($action['onClick']) && !empty($action['modal'])) {
        // The form is only there for its tokens: the link posts it from JS.
        $formId = str_replace('.', '', uniqid('headerPostModal', true));
        $this->append('headerActionForms', $this->Form->create(false, [
            'url' => $action['url'],
            'id' => $formId,
            'style' => 'display:none;',
        ]) . $this->Form->end());
        $href = '#';
        $onClick = 'event.preventDefault(); openModalPostForm(\'' . $formId . '\''
            . (empty($action['size']) ? '' : ', \'' . $action['size'] . '\'')
            . ');';
    } elseif ($type === 'action' && empty($action['onClick'])) {
        $linkOptions = [
            'class' => $class,
            'escape' => false,
            'inline' => false,
            'block' => 'headerActionForms',
        ];
        foreach (['id', 'title'] as $attribute) {
            if (!empty($action[$attribute])) {
                $linkOptions[$attribute] = $action[$attribute];
            }
        }
        if ($tab !== null) {
            $linkOptions['data-header-tab'] = $tab;
        }
        return $this->Form->postLink(
            $icon . $label,
            $action['url'],
            $linkOptions,
            $action['confirm'] ?? false
        );
    }

    return '<a' . $headerActionAttributes([
        'href' => $href,
        'class' => $class,
        'id' => $action['id'] ?? null,
        'title' => $action['title'] ?? null,
        'download' => $action['download'] ?? null,
        'data-header-tab' => $tab,
        'onclick' => $onClick,
    ] + ($action['attributes'] ?? [])) . '>' . $icon . $label . '</a>';
};

$renderHeaderMenu = function (array $entries) use ($renderHeaderAction) {
    $out = '<ul class="dropdown-menu dropdown-menu-end shadow-sm">';
    foreach ($entries as $entry) {
        if (($entry['type'] ?? '') === 'divider') {
            $out .= '<li><hr class="dropdown-divider"></li>';
            continue;
        }
        $out .= '<li>' . $renderHeaderAction(
            $entry,
            ['asItem' => true, 'skipTab' => true]
        ) . '</li>';
    }
    return $out . '</ul>';
};

// Group same-behaviour actions, then normalise every slot of the strip to
// one of: button | split (button + caret) | menu (labelled dropdown).
$headerActionStrip = [];
if (!empty($headerActions)) {
    // The postLink forms of a previous render must not pile up here.
    $this->assign('headerActionForms', '');
    $groupOverrides = (isset($headerActionGroups)
        && is_array($headerActionGroups)) ? $headerActionGroups : [];
    $slots = [];
    $slotIndexes = [];
    foreach ($headerActions as $action) {
        $type = $action['type'] ?? 'navigate';
        $group = isset($headerActionTypes[$type]) ? ($action['group'] ?? $type) : $type;
        $mode = $groupOverrides[$group]['mode'] ?? 'split';
        if (!isset($headerActionTypes[$group]) || $mode === 'none'
            || !empty($action['standalone'])
        ) {
            $slots[] = ['kind' => 'single', 'action' => $action];
            continue;
        }
        // Tab-scoped actions only ever share the strip with their own tab.
        $key = $group . '|' . ($action['tab'] ?? '');
        if (!isset($slotIndexes[$key])) {
            $slotIndexes[$key] = count($slots);
            $slots[] = [
                'kind' => 'group',
                'type' => $group,
                'mode' => $mode,
                'tab' => $action['tab'] ?? null,
                'members' => [],
            ];
        }
        $slots[$slotIndexes[$key]]['members'][] = $action;
    }

    foreach ($slots as $slot) {
        if ($slot['kind'] === 'single') {
            $action = $slot['action'];
            if (($action['type'] ?? '') === 'html') {
                $headerActionStrip[] = [
                    'kind' => 'html',
                    'html' => $action['html'] ?? '',
                ];
                continue;
            }
            if (($action['type'] ?? '') !== 'dropdown') {
                $headerActionStrip[] = [
                    'kind' => 'button',
                    'action' => $action,
                ];
                continue;
            }
            $headerActionStrip[] = [
                'kind' => 'menu',
                'label' => $action['label'] ?? '',
                'icon' => $action['icon'] ?? null,
                'class' => $action['class'] ?? 'btn btn-outline-dark',
                'tab' => $action['tab'] ?? null,
                'entries' => $action['children'] ?? [],
            ];
            continue;
        }

        $members = $slot['members'];
        $type = $slot['type'];
        if (count($members) === 1) {
            // Alone in a group it joined, it still wears that group's style.
            if (($members[0]['type'] ?? 'navigate') !== $type) {
                $members[0] += ['class' => $headerActionTypes[$type]['class']];
            }
            $headerActionStrip[] = [
                'kind' => 'button',
                'action' => $members[0],
            ];
            continue;
        }

        $override = $groupOverrides[$type] ?? [];
        $style = $override['class'] ?? $headerActionTypes[$type]['class'];
        if ($slot['mode'] === 'dropdown') {
            $headerActionStrip[] = [
                'kind' => 'menu',
                'label' => $override['label']
                    ?? $headerActionTypes[$type]['label'],
                'icon' => array_key_exists('icon', $override)
                    ? $override['icon']
                    : $headerActionTypes[$type]['icon'],
                'class' => $style,
                'tab' => $slot['tab'],
                'entries' => $members,
            ];
            continue;
        }

        $primary = count($members) - 1;
        foreach ($members as $index => $member) {
            if (!empty($member['primary'])) {
                $primary = $index;
                break;
            }
        }
        $entries = $members;
        unset($entries[$primary]);
        $headerActionStrip[] = [
            'kind' => 'split',
            'action' => $members[$primary],
            // The visible button keeps its own style override, if any.
            'class' => $members[$primary]['class'] ?? $style,
            'tab' => $slot['tab'],
            'entries' => $entries,
        ];
    }
}
?>

<div class="container-fluid py-3">

    <div class="d-flex justify-content-between align-items-center">

        <div class="d-flex flex-column align-items-start gap-1" data-tour="page-title">
            <?php if ($breadcrumb): ?>
                <span class="text-muted text-uppercase fw-semibold"
                        style="font-size:0.68rem; letter-spacing:0.07em;">
                    <?= $breadcrumb ?>
                    <?php if (!empty($headerBreadcrumbSuffix)): ?>
                        <span class="ms-1 border rounded px-1 font-monospace text-body">
                            <?= h($headerBreadcrumbSuffix) ?>
                        </span>
                    <?php endif; ?>
                </span>
            <?php endif; ?>
            <div class="d-flex align-items-center gap-2 ">
                <h1 class="mb-0 fw-bold lh-1 d-flex" style="font-size:2rem; word-break:break-word; max-width:100%;">
                    <?= $title ?>
                </h1>
                <?php // headerCountText => '' is the opt-out for pages whose paginator counts something other than the page's subject ?>
                <?php if ($countDisplay !== null && $countDisplay !== ''): ?>
                    <span class="badge rounded-pill bg-primary fw-semibold px-3" id="headerCountBadge">
                        <?= h($countDisplay) ?>
                    </span>
                <?php endif; ?>
            </div>

            <?php if (!$headerDescriptionTabbed && !empty($headerDescriptions[''])): ?>
                <span class="text-muted mt-1 mb-2" style="font-size:0.85rem;">
                    <?= $headerDescriptions[''] ?>
                </span>
            <?php elseif ($headerDescriptionTabbed): ?>
                <div>
                    <?php foreach ($headerDescriptions as $tabId => $text): ?>
                        <?php if ($tabId === ''): continue; endif; ?>
                        <p class="text-muted mt-1 mb-2 d-none" style="font-size:0.85rem;"
                           data-header-tab="<?= h($tabId) ?>">
                            <?= $text ?>
                        </p>
                    <?php endforeach; ?>
                    <?php if (!empty($headerDescriptions[''])): ?>
                        <p class="text-muted mt-1 mb-2" style="font-size:0.85rem;"
                           data-header-tab-fallback>
                            <?= $headerDescriptions[''] ?>
                        </p>
                    <?php else: ?>
                        <div style="height: 0.5rem;" data-header-tab-fallback></div>
                    <?php endif; ?>
                </div>
            <?php else: //small space, just to match the size of the Flash messages ?>
                <div style="height: 0.5rem;"></div>
            <?php endif; ?>
        </div>

        <?php if (!empty($headerActionStrip)): ?>
            <?php // A long description wraps beside the actions, not the actions under each other. ?>
            <div class="ov-page-actions d-flex gap-2 align-items-center flex-wrap flex-lg-shrink-0"
                 data-tour="page-actions">
                <?php foreach ($headerActionStrip as $slot): ?>
                    <?php
                    $tabAttr = empty($slot['tab'])
                        ? ''
                        : ' data-header-tab="' . h($slot['tab']) . '"';
                    $tabHidden = empty($slot['tab']) ? '' : ' d-none';
                    ?>

                    <?php if ($slot['kind'] === 'button'): ?>
                        <?= $renderHeaderAction($slot['action']) ?>

                    <?php elseif ($slot['kind'] === 'html'): ?>
                        <?= $slot['html'] ?>

                    <?php elseif ($slot['kind'] === 'split'): ?>

                        <div class="btn-group<?= $tabHidden ?>"<?= $tabAttr ?>>
                            <?= $renderHeaderAction($slot['action'], [
                                'class' => $slot['class'],
                                'skipTab' => true,
                            ]) ?>
                            <button type="button"
                                    class="<?= h($slot['class']) ?> dropdown-toggle dropdown-toggle-split"
                                    data-bs-toggle="dropdown" aria-expanded="false"
                                    aria-label="<?= h(__('More actions')) ?>"></button>
                            <?= $renderHeaderMenu($slot['entries']) ?>
                        </div>

                    <?php else: ?>

                        <div class="dropdown<?= $tabHidden ?>"<?= $tabAttr ?>>
                            <button class="<?= h($slot['class']) ?> fw-semibold d-flex align-items-center gap-2 dropdown-toggle"
                                    type="button" data-bs-toggle="dropdown" aria-expanded="false">
                                <?php if (!empty($slot['icon'])): ?>
                                    <i class="fas fa-<?= h($slot['icon']) ?>"></i>
                                <?php endif; ?>
                                <?= h($slot['label']) ?>
                            </button>
                            <?= $renderHeaderMenu($slot['entries']) ?>
                        </div>

                    <?php endif; ?>

                <?php endforeach; ?>
            </div>
            <?php // hidden CSRF forms of the POST actions, parked out of the button groups ?>
            <?= $this->fetch('headerActionForms') ?>
        <?php endif; ?>

    </div>

    <?php if (!empty($headerStats)): ?>
        <div class="row g-3 mt-2" data-tour="page-stats">
            <?php foreach ($headerStats as $stat): ?>
                <?php
                    $color = h($stat['color'] ?? 'secondary');
                    $subtitleColor = h($stat['subtitleColor'] ?? 'muted');
                ?>
                <div class="col-12 col-sm-6 col-xl-3">
                    <div class="card h-100 border-0 border-start border-4
                                border-<?= $color ?>"
                            style="background:var(--bs-body-secondary-bg,
                                var(--bs-secondary-bg));">
                        <div class="card-body p-3 d-flex
                                    justify-content-between align-items-start">
                            <div>
                                <div class="text-uppercase fw-semibold text-secondary mb-1"
                                        style="font-size:0.65rem; letter-spacing:0.08em;">
                                    <?= h($stat['label']) ?>
                                </div>
                                <div class="fw-bold lh-1 mb-1"
                                        style="font-size:1.75rem;">
                                    <?= h($stat['value']) ?>
                                </div>
                                <?php if (!empty($stat['subtitle'])): ?>
                                    <div class="text-<?= $subtitleColor ?>"
                                            style="font-size:0.75rem;">
                                        <?php if (!empty($stat['subtitleIcon'])): ?>
                                            <i class="fas fa-<?= h($stat['subtitleIcon']) ?> me-1"></i>
                                        <?php endif; ?>
                                        <?= h($stat['subtitle']) ?>
                                    </div>
                                <?php endif; ?>
                            </div>
                            <?php if (!empty($stat['icon'])): ?>
                                <i class="fas fa-<?= h($stat['icon']) ?> text-<?= $color ?> opacity-25" style="font-size:1.25rem;"></i>
                            <?php endif; ?>
                        </div>
                    </div>
                </div>
            <?php endforeach; ?>
        </div>
    <?php endif; ?>

</div>

