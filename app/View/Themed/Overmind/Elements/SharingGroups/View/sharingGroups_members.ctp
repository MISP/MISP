<?php
/*
 * Who is in the group. The controller drops the list when
 * Security.hide_organisations_in_sharing_groups hides it from this user,
 * leaving only the member count.
 *
 * One row per organisation: its name, its users (when the reader may see the
 * organisation index), the events it created in this group and its
 * membership. Its id, UUID and profile are in the card its name opens on
 * hover (sharing-group-view.css .sgm-peek).
 */
$sharingGroup = $sg['SharingGroup'] ?? [];
$listed = isset($sg['SharingGroupOrg']);
$members = $sg['SharingGroupOrg'] ?? [];
$facts = ($memberFacts ?? []) + ['orgs' => [], 'events' => [], 'users' => false];
$sgId = (int)($sharingGroup['id'] ?? 0);
$ownerId = (int)($sg['Organisation']['id'] ?? $sharingGroup['org_id'] ?? 0);
$myOrgId = (int)($me['org_id'] ?? 0);

$cardHeader = function ($title, $subtitle, $extra = '') {
    return sprintf(
        '<div class="p-3 border-bottom"><div class="d-flex align-items-center gap-2 flex-wrap">'
        . '<div class="rounded-2 d-flex align-items-center justify-content-center bg-primary-subtle text-primary flex-shrink-0" style="width:36px;height:36px;">'
        . '<i class="misp-icon misp-icon-organisation misp-simple"></i></div>'
        . '<div class="me-auto"><div class="fw-bold lh-1">%s</div><div class="small text-muted mt-1">%s</div></div>%s'
        . '</div></div>',
        h($title),
        $subtitle,
        $extra
    );
};
$pill = function ($icon, $text, $class, $title = '') {
    return sprintf(
        '<span class="badge rounded-pill fw-normal flex-shrink-0 %s"%s><i class="%s me-1"></i>%s</span>',
        $class,
        $title === '' ? '' : ' title="' . h($title) . '"',
        h($icon),
        h($text)
    );
};

if (!$listed) {
    $count = (int)($sharingGroup['org_count'] ?? 0);
    echo '<div class="card mb-3 shadow-sm" data-tour="sharing-group-members">'
        . $cardHeader(__('Member organisations'), h(__n('%s organisation', '%s organisations', $count, $count)))
        . '<div class="card-body text-center text-body-secondary small py-4"><i class="fas fa-eye-slash me-1 opacity-50"></i>'
        . h(__('The members of a sharing group are not shown on this instance.')) . '</div></div>';
    return;
}

$rows = [];
foreach ($members as $member) {
    $org = $member['Organisation'] ?? [];
    $orgId = (int)($org['id'] ?? $member['org_id'] ?? 0);
    if (!$orgId || isset($rows[$orgId])) {
        continue;
    }
    $rows[$orgId] = [
        'org' => $org,
        'id' => $orgId,
        'local' => !empty($org['local']),
        'extend' => !empty($member['extend']),
        'owner' => $orgId === $ownerId,
        'you' => $orgId === $myOrgId,
        'profile' => $facts['orgs'][$orgId] ?? ['nationality' => '', 'country_code' => null, 'sector' => '', 'type' => '', 'user_count' => null],
        'events' => $facts['events'][$orgId] ?? ['count' => 0, 'last' => 0],
    ];
}
// The creator and the reader's organisation first, as the badge popover lists them.
uasort($rows, function ($a, $b) {
    $rank = function ($row) {
        return $row['owner'] ? 0 : ($row['you'] ? 1 : 2);
    };
    return $rank($a) - $rank($b) ?: strnatcasecmp($a['org']['name'] ?? '', $b['org']['name'] ?? '');
});
$rows = array_values($rows);

$total = count($rows);
$scopes = [
    'local' => ['label' => __('Local'), 'icon' => 'fas fa-house', 'count' => 0],
    'remote' => ['label' => __('Remote'), 'icon' => 'fas fa-globe', 'count' => 0],
    'extend' => ['label' => __('Can extend'), 'icon' => 'fas fa-user-plus', 'count' => 0],
];
foreach ($rows as $row) {
    $scopes[$row['local'] ? 'local' : 'remote']['count']++;
    $scopes['extend']['count'] += $row['extend'] ? 1 : 0;
}
$scopes = array_filter($scopes, function ($scope) {
    return $scope['count'] > 0;
});

$subtitle = [h(__n('%s organisation', '%s organisations', $total, $total))];
if (!empty($scopes['extend'])) {
    $subtitle[] = h(__n('%s can extend', '%s can extend', $scopes['extend']['count'], $scopes['extend']['count']));
}

$showUsers = !empty($facts['users']);
$isSiteAdminViewer = !empty($me['Role']['perm_site_admin']);
$isOrgAdminViewer = !empty($me['Role']['perm_admin']);

$sortHeader = function ($key, $label, $class = '') {
    return sprintf(
        '<th%s><a href="#" role="button" class="text-decoration-none" data-sgm-sort="%s">'
        . '<span class="sortable-header">%s<i class="sort-icon"></i></span></a></th>',
        $class === '' ? '' : ' class="' . $class . '"',
        h($key),
        h($label)
    );
};

$toolbar = '';
if ($total > 0) {
    $copyItem = function ($field, $label) {
        return '<li><button type="button" class="dropdown-item" data-sgm-copy="' . h($field) . '">' . h($label) . '</button></li>';
    };
    $toolbar = ($total > 1
        ? '<div class="input-group input-group-sm" style="max-width:220px;">'
            . '<span class="input-group-text border-end-0 bg-body"><i class="fas fa-search text-muted small"></i></span>'
            . '<input type="search" class="form-control border-start-0 ps-0" data-sgm-search autocomplete="off"'
            . ' placeholder="' . h(__('Filter…')) . '" aria-label="' . h(__('Filter the members')) . '">'
            . '</div>'
        : '');
}
?>
<div class="card mb-3 shadow-sm flex-grow-1" data-tour="sharing-group-members" data-sgm>
    <?= $cardHeader(__('Member organisations'), implode(' &middot; ', $subtitle), $toolbar) ?>

    <?php if (count($scopes) > 1): ?>
        <div class="d-flex flex-wrap gap-1 px-3 py-2 border-bottom" role="group" aria-label="<?= h(__('Filter the members')) ?>">
            <button type="button" class="btn btn-sm rounded-pill btn-primary" data-sgm-scope="" aria-pressed="true">
                <?= __('All') ?> <span class="opacity-75"><?= h($total) ?></span>
            </button>
            <?php foreach ($scopes as $key => $scope): ?>
                <button type="button" class="btn btn-sm rounded-pill btn-outline-secondary d-inline-flex align-items-center gap-1"
                        data-sgm-scope="<?= h($key) ?>" aria-pressed="false">
                    <i class="<?= h($scope['icon']) ?>"></i><?= h($scope['label']) ?>
                    <span class="opacity-75"><?= h($scope['count']) ?></span>
                </button>
            <?php endforeach; ?>
        </div>
    <?php endif; ?>

    <?php if ($total === 0): ?>
        <div class="card-body text-center text-body-secondary small py-4">
            <i class="fas fa-user-slash me-1 opacity-50"></i><?= __('No organisation is a member yet.') ?>
        </div>
    <?php else: ?>
        <?php // Uncapped, the table's fractional height would still scroll by a pixel. ?>
        <div class="table-responsive" style="<?= $total > 12 ? 'max-height:34rem;' : 'overflow-y:hidden;' ?>">
            <table class="table align-middle mb-0 ix-table">
                <thead>
                    <tr>
                        <?= $sortHeader('name', __('Organisation')) ?>
                        <?= $showUsers ? $sortHeader('users', __('Users'), 'text-end') : '' ?>
                        <?= $sortHeader('events', __('Events here'), 'text-end') ?>
                        <th><?= __('Membership') ?></th>
                    </tr>
                </thead>
                <tbody data-sgm-rows>
                    <?php foreach ($rows as $index => $row): ?>
                        <?php
                        $org = $row['org'];
                        $profile = $row['profile'];
                        $events = $row['events'];
                        $haystack = implode(' ', [
                            $org['name'] ?? '', $org['uuid'] ?? '', '#' . $row['id'],
                            $profile['nationality'], $profile['sector'], $profile['type'],
                        ]);
                        $profileLine = array_filter([$profile['sector'], $profile['type']], 'strlen');
                        ?>
                        <tr data-sgm-row
                            data-order="<?= (int)$index ?>"
                            data-id="<?= (int)$row['id'] ?>"
                            data-uuid="<?= h($org['uuid'] ?? '') ?>"
                            data-name="<?= h($org['name'] ?? '') ?>"
                            data-users="<?= (int)$profile['user_count'] ?>"
                            data-events="<?= (int)$events['count'] ?>"
                            data-local="<?= $row['local'] ? '1' : '0' ?>"
                            data-extend="<?= $row['extend'] ? '1' : '0' ?>"
                            data-text="<?= h(mb_strtolower($haystack)) ?>">
                            <td class="sgm-org">
                                <span class="sgm-peek-ref" data-sgm-peek>
                                    <?= $this->element('genericElementsBS5/Badges/organisation', ['org' => $org]) ?>
                                    <template>
                                        <div class="sgm-peek">
                                            <div class="sgm-peek-head">
                                                <span class="sgm-peek-tile"><?= $this->EventIndex->orgTile($org, 36) ?></span>
                                                <div class="min-w-0">
                                                    <a class="sgm-peek-name" href="<?= h($baseurl . '/organisations/view/' . $row['id']) ?>"><?= h($org['name'] ?? '') ?></a>
                                                    <div class="sgm-peek-meta">
                                                        <span><i class="fas <?= $row['local'] ? 'fa-house' : 'fa-globe' ?>"></i><?= $row['local'] ? __('Local') : __('Remote') ?></span>
                                                        <?php if ($profile['nationality'] !== ''): ?>
                                                            <span class="d-inline-flex align-items-center gap-1">
                                                                <?= empty($profile['country_code']) ? '<i class="fas fa-flag"></i>' : $this->Icon->countryFlag($profile['country_code'], $profile['nationality']) ?>
                                                                <?= h($profile['nationality']) ?>
                                                            </span>
                                                        <?php endif; ?>
                                                        <?php if (!empty($profileLine)): ?>
                                                            <span><i class="fas fa-industry"></i><?= h(implode(' · ', $profileLine)) ?></span>
                                                        <?php endif; ?>
                                                    </div>
                                                </div>
                                            </div>
                                            <div class="sgm-peek-id">
                                                <?= $this->element('genericElementsBS5/Badges/identity_pill', [
                                                    'id' => $row['id'],
                                                    'uuid' => $org['uuid'] ?? '',
                                                ]) ?>
                                            </div>
                                        </div>
                                    </template>
                                </span>
                            </td>
                            <?php if ($showUsers): ?>
                                <td class="text-end text-nowrap sgm-num">
                                    <?php $users = (int)$profile['user_count']; ?>
                                    <?php if ($users > 0 && ($isSiteAdminViewer || ($isOrgAdminViewer && $row['you']))): ?>
                                        <a class="text-decoration-none" href="<?= h($baseurl . '/admin/users/index/searchorg:' . $row['id']) ?>"
                                           title="<?= h(__('View users in this organisation')) ?>"><?= h($users) ?></a>
                                    <?php else: ?>
                                        <span class="<?= $users === 0 ? 'text-body-secondary' : '' ?>"><?= h($users) ?></span>
                                    <?php endif; ?>
                                </td>
                            <?php endif; ?>
                            <td class="text-end text-nowrap sgm-num">
                                <?php if ($events['count'] > 0): ?>
                                    <a class="text-decoration-none fw-semibold"
                                       href="<?= h($baseurl . '/events/index/searchsharinggroup:' . $sgId . '/searchorg:' . $row['id']) ?>"
                                       title="<?= h(__('Events this organisation created in this sharing group, the last changed on %s', date('Y-m-d', $events['last']))) ?>"><?= h($events['count']) ?></a>
                                <?php else: ?>
                                    <span class="text-body-secondary">0</span>
                                <?php endif; ?>
                            </td>
                            <td>
                                <div class="d-flex flex-wrap gap-1">
                                    <?= $row['local']
                                        ? $pill('fas fa-house', __('Local'), 'text-bg-success')
                                        : $pill('fas fa-globe', __('Remote'), 'border bg-body text-body-secondary') ?>
                                    <?php if ($row['owner']): ?>
                                        <?= $pill('fas fa-crown', __('Creator'), 'bg-primary-subtle text-primary-emphasis border border-primary-subtle', __('Created this sharing group')) ?>
                                    <?php endif; ?>
                                    <?php if ($row['extend']): ?>
                                        <?= $pill('fas fa-user-plus', __('Can extend'), 'border bg-body text-body-secondary', __('Can add organisations and instances to this group')) ?>
                                    <?php endif; ?>
                                    <?php if ($row['you']): ?>
                                        <?= $pill('fas fa-circle-user', __('You'), 'border bg-body text-body-secondary', __('Your organisation')) ?>
                                    <?php endif; ?>
                                </div>
                            </td>
                        </tr>
                    <?php endforeach; ?>
                </tbody>
            </table>
        </div>
        <div class="text-center text-body-secondary small py-4 d-none" data-sgm-empty>
            <i class="fas fa-filter-circle-xmark me-1 opacity-50"></i><?= __('No organisation matches this filter.') ?>
        </div>
        <div class="card-footer bg-body small text-body-secondary py-2 px-3 d-none" data-sgm-footer></div>
        <script type="application/json" data-sgm-i18n><?= json_encode([
            'shown' => __('%s of %s organisations shown'),
            'copied' => [
                'uuid' => __('UUIDs copied to clipboard'),
                'id' => __('IDs copied to clipboard'),
                'name' => __('Names copied to clipboard'),
            ],
        ], JSON_HEX_TAG | JSON_HEX_AMP | JSON_HEX_APOS | JSON_HEX_QUOT | JSON_UNESCAPED_UNICODE) ?></script>
    <?php endif; ?>
</div>

<?php if ($total > 0): ?>
<script>
(function () {
    document.querySelectorAll('[data-sgm]:not([data-sgm-bound])').forEach(function (card) {
        card.setAttribute('data-sgm-bound', '');
        var body = card.querySelector('[data-sgm-rows]');
        var rows = Array.prototype.slice.call(body.querySelectorAll('[data-sgm-row]'));
        var search = card.querySelector('[data-sgm-search]');
        var scopeButtons = card.querySelectorAll('[data-sgm-scope]');
        var sortLinks = card.querySelectorAll('[data-sgm-sort]');
        var empty = card.querySelector('[data-sgm-empty]');
        var footer = card.querySelector('[data-sgm-footer]');
        var i18n = JSON.parse(card.querySelector('[data-sgm-i18n]').textContent);
        var state = { query: '', scope: '', sort: '', dir: 1 };
        var numeric = { users: true, events: true };

        function matches(row) {
            var d = row.dataset;
            if (state.scope === 'local' && d.local !== '1') return false;
            if (state.scope === 'remote' && d.local !== '0') return false;
            if (state.scope === 'extend' && d.extend !== '1') return false;
            return state.query === '' || d.text.indexOf(state.query) !== -1;
        }

        function apply() {
            var shown = 0;
            rows.forEach(function (row) {
                var on = matches(row);
                row.classList.toggle('d-none', !on);
                shown += on ? 1 : 0;
            });
            empty.classList.toggle('d-none', shown !== 0);
            var filtered = state.query !== '' || state.scope !== '';
            footer.classList.toggle('d-none', !filtered || shown === 0);
            footer.textContent = i18n.shown.replace('%s', shown).replace('%s', rows.length);
        }

        function sortRows() {
            var key = state.sort;
            rows.slice().sort(function (a, b) {
                if (key === '') {
                    return a.dataset.order - b.dataset.order;
                }
                var diff = numeric[key]
                    ? parseInt(a.dataset[key], 10) - parseInt(b.dataset[key], 10)
                    : a.dataset[key].localeCompare(b.dataset[key], undefined, { sensitivity: 'base', numeric: true });
                return diff * state.dir || a.dataset.order - b.dataset.order;
            }).forEach(function (row) { body.appendChild(row); });
            sortLinks.forEach(function (link) {
                var on = link.dataset.sgmSort === key;
                link.classList.toggle('asc', on && state.dir === 1);
                link.classList.toggle('desc', on && state.dir === -1);
            });
        }

        sortLinks.forEach(function (link) {
            link.addEventListener('click', function (event) {
                event.preventDefault();
                var key = link.dataset.sgmSort;
                var first = numeric[key] ? -1 : 1;
                if (state.sort !== key) {
                    state.sort = key;
                    state.dir = first;
                } else if (state.dir === first) {
                    state.dir = -first;
                } else {
                    state.sort = '';
                }
                sortRows();
            });
        });

        scopeButtons.forEach(function (button) {
            button.addEventListener('click', function () {
                state.scope = button.dataset.sgmScope;
                scopeButtons.forEach(function (other) {
                    var on = other === button;
                    other.classList.toggle('btn-primary', on);
                    other.classList.toggle('btn-outline-secondary', !on);
                    other.setAttribute('aria-pressed', on ? 'true' : 'false');
                });
                apply();
            });
        });

        if (search) {
            var debounce;
            search.addEventListener('input', function () {
                clearTimeout(debounce);
                debounce = setTimeout(function () {
                    state.query = search.value.trim().toLowerCase();
                    apply();
                }, 120);
            });
        }

        card.querySelectorAll('[data-sgm-copy]').forEach(function (item) {
            item.addEventListener('click', function () {
                var field = item.dataset.sgmCopy;
                var values = rows.filter(function (row) {
                    return !row.classList.contains('d-none');
                }).map(function (row) { return row.dataset[field]; }).filter(Boolean);
                copyValueToClipboard(values.join('\n'), i18n.copied[field]);
            });
        });
    });

    /*
     * A member's card, opened by hovering (or focusing) its name: it stays
     * open while the pointer is on it, so the id and UUID can be copied.
     */
    if (window.sgmPeekBound) {
        return;
    }
    window.sgmPeekBound = true;
    var REF = '[data-sgm-peek]';
    var POP = '.sgm-peek-popover';
    var current = null;
    var openTimer = null;
    var closeTimer = null;

    function show(ref) {
        clearTimeout(closeTimer);
        if (current === ref) return;
        hide();
        var tpl = ref.querySelector('template');
        var popover = bootstrap.Popover.getOrCreateInstance(ref, {
            trigger: 'manual',
            html: true,
            animation: false,
            // Below the name, so it never hides the row's own figures.
            placement: 'bottom',
            fallbackPlacements: ['top'],
            container: 'body',
            customClass: 'ev-peek-popover sgm-peek-popover',
            popperConfig: function (config) {
                config.modifiers.push({ name: 'preventOverflow', options: { padding: 8 } });
                return config;
            },
            // An element is placed as is, past the sanitizer: it is the server's markup.
            content: function () { return tpl.content.firstElementChild.cloneNode(true); },
        });
        current = ref;
        ref.classList.add('is-open');
        popover.show();
    }

    function hide() {
        if (!current) return;
        var ref = current;
        current = null;
        ref.classList.remove('is-open');
        var popover = bootstrap.Popover.getInstance(ref);
        if (popover) popover.hide();
    }

    function closeSoon() {
        clearTimeout(openTimer);
        clearTimeout(closeTimer);
        closeTimer = setTimeout(hide, 200);
    }

    document.addEventListener('mouseover', function (event) {
        var target = event.target && event.target.closest ? event.target : null;
        if (!target) return;
        var ref = target.closest(REF);
        if (ref) {
            clearTimeout(closeTimer);
            clearTimeout(openTimer);
            openTimer = setTimeout(function () { show(ref); }, current ? 0 : 150);
            return;
        }
        if (current && target.closest(POP)) clearTimeout(closeTimer);
    });
    document.addEventListener('mouseout', function (event) {
        var from = event.target && event.target.closest ? event.target.closest(REF + ', ' + POP) : null;
        if (!from) return;
        if (event.relatedTarget && from.contains(event.relatedTarget)) return;
        closeSoon();
    });
    document.addEventListener('focusin', function (event) {
        var ref = event.target && event.target.closest ? event.target.closest(REF) : null;
        if (ref) {
            show(ref);
        } else if (current && !(event.target.closest && event.target.closest(POP))) {
            hide();
        }
    });
    document.addEventListener('keydown', function (event) {
        if (event.key === 'Escape') hide();
    });
})();
</script>
<?php endif; ?>
