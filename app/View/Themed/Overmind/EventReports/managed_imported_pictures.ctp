<?php
$title = __('Imported pictures');
$unreferencedCount = count(array_filter($data, function (array $entry) {
    return empty($entry['is_referenced']);
}));

$this->set('headerTitle', $title);
$this->set('headerDescription', h(__('Pictures imported into event reports and stored on this instance. A picture no report references any more can be deleted.')));
$this->set('headerBreadcrumb', [
    ['label' => __('Event Reports'), 'url' => ['controller' => 'eventReports', 'action' => 'index']],
    $title,
]);
$this->set('headerCount', count($data));

$headerActions = [];
if ($isSiteAdmin) {
    $headerActions[] = [
        'type' => 'action',
        'label' => __('Purge unreferenced pictures'),
        'icon' => 'trash',
        'class' => 'btn btn-outline-danger',
        'onClick' => 'mipPurgeUnreferenced',
    ];
}
$this->set('headerActions', $headerActions);

$pictureUrl = function (array $entry) use ($baseurl) {
    return $baseurl . '/eventReports/viewPicture/' . rawurlencode($entry['filename']);
};

$fields = [
    [
        'name' => __('Picture'),
        'data_path' => 'filename',
        'element' => 'custom',
        'class' => 'mip-col-thumb',
        'function' => function (array $entry) use ($pictureUrl) {
            $url = $pictureUrl($entry);
            return sprintf(
                '<a href="%s" target="_blank" rel="noopener" class="mip-thumb d-inline-block lh-1 rounded focus-ring" title="%s">'
                    . '<img src="%s" alt="%s" class="img-thumbnail object-fit-contain" loading="lazy"></a>',
                h($url),
                h(__('Open the full picture')),
                h($url),
                h($entry['filename'])
            );
        },
    ],
    [
        'name' => __('Filename'),
        'data_path' => 'filename',
        'element' => 'custom',
        'function' => function (array $entry) {
            return '<span class="font-monospace text-break">' . h($entry['filename']) . '</span>';
        },
    ],
    [
        'name' => __('Alias'),
        'data_path' => 'alias',
        'element' => 'custom',
        'class' => 'mip-col-alias',
        'function' => function (array $entry) {
            return sprintf(
                '<form class="mip-alias input-group input-group-sm flex-nowrap" data-filename="%s" novalidate>'
                    . '<input type="text" class="form-control" value="%s" placeholder="%s" aria-label="%s">'
                    . '<button type="submit" class="btn btn-outline-primary"><i class="fas fa-floppy-disk me-1"></i>%s</button>'
                    . '</form>',
                h($entry['filename']),
                h($entry['alias']),
                h(__('No alias')),
                h(__('Alias of %s', $entry['filename'])),
                h(__('Save'))
            );
        },
    ],
    [
        'name' => __('Referenced'),
        'data_path' => 'is_referenced',
        'element' => 'custom',
        'class' => 'text-nowrap',
        'function' => function (array $entry) {
            if (!empty($entry['is_referenced'])) {
                return '<span class="badge text-bg-success"><i class="fas fa-link me-1"></i>'
                    . h(__('Referenced')) . '</span>';
            }
            return '<span class="badge text-bg-secondary"><i class="fas fa-link-slash me-1"></i>'
                . h(__('Unreferenced')) . '</span>';
        },
    ],
    [
        'name' => __('References'),
        'data_path' => 'reference_count',
        'element' => 'count',
        'class' => 'text-nowrap',
    ],
];
if ($isSiteAdmin) {
    $fields[] = [
        'name' => __('Actions'),
        'element' => 'row_actions',
        'data_path' => 'filename',
        'actions' => [
            [
                'type' => 'js',
                'label' => __('Delete'),
                'icon' => 'trash',
                'class' => 'text-danger',
                'onclick' => 'mipConfirmDelete(this)',
            ],
        ],
    ];
}

echo $this->element('genericElementsBS5/IndexTable/scaffold', [
    'item_url' => '/eventReports',
    'scaffold_data' => [
        'containerId' => 'importedPictures',
        'data' => [
            'data' => $data,
            'card_view' => false,
            'skip_pagination' => true,
            'primary_id_path' => 'filename',
            'empty_message' => __('No picture has been imported into an event report on this instance.'),
            'fields' => $fields,
        ],
    ],
]);
?>

<?php if ($isSiteAdmin): ?>
<div class="d-none" aria-hidden="true">
    <?php foreach ($data as $entry): ?>
        <?= $this->Form->postLink(
            '',
            $baseurl . '/eventReports/deletePicture/' . rawurlencode($entry['filename']),
            [
                'data-mip-delete' => $entry['filename'],
                'data-mip-references' => (int)$entry['reference_count'],
                'tabindex' => '-1',
            ]
        ) ?>
    <?php endforeach; ?>
</div>
<?php endif; ?>

<style>
    #importedPictures_content .mip-thumb img {
        width: 8rem;
        height: 6rem;
        background: var(--bs-tertiary-bg);
    }

    #importedPictures_content td.mip-col-thumb {
        width: 9rem;
    }

    #importedPictures_content td.mip-col-alias {
        min-width: 16rem;
    }

    #importedPictures_content .table-scroll {
        height: auto;
    }
</style>

<script>
(function () {
    var UNREFERENCED = <?= (int)$unreferencedCount ?>;
    var MSG = <?= json_encode([
        'cancel' => __('Cancel'),
        'deleteTitle' => __('Are you sure you want to delete this picture?'),
        'deleteReferenced' => __('It is still referenced by %s report(s), which will show a broken picture.'),
        'delete' => __('Delete'),
        'purgeTitle' => __('Purge unreferenced pictures?'),
        'purgeBody' => __('%s picture(s) that no event report references will be deleted from this instance.'),
        'purge' => __('Purge'),
        'purgeNothing' => __('Every picture is referenced by at least one report: there is nothing to purge.'),
        'purgeDone' => __('Purged unused images'),
        'purgeFail' => __('The unreferenced pictures could not be purged.'),
        'aliasDone' => __('Alias set'),
        'aliasFail' => __('Error setting alias'),
    ], JSON_HEX_TAG | JSON_HEX_AMP | JSON_HEX_APOS | JSON_HEX_QUOT) ?>;

    function posterFor(filename) {
        return Array.prototype.find.call(
            document.querySelectorAll('[data-mip-delete]'),
            function (el) { return el.dataset.mipDelete === filename; }
        ) || null;
    }

    window.mipConfirmDelete = function (trigger) {
        var row = trigger.closest('tr[data-primary-id]');
        var poster = row ? posterFor(row.dataset.primaryId) : null;
        if (!poster) { return; }
        var references = parseInt(poster.dataset.mipReferences, 10) || 0;
        showConfirmModal({
            title: MSG.deleteTitle,
            body: '<p class="font-monospace text-break mb-0">' + escapeHtml(row.dataset.primaryId) + '</p>'
                + (references > 0
                    ? '<p class="text-danger small mt-2 mb-0">'
                        + escapeHtml(MSG.deleteReferenced.replace('%s', references)) + '</p>'
                    : ''),
            confirmLabel: MSG.delete,
            confirmClass: 'btn-danger',
            cancelLabel: MSG.cancel,
            onConfirm: function () { poster.click(); }
        });
    };

    window.mipPurgeUnreferenced = function () {
        if (UNREFERENCED === 0) {
            showToast(MSG.purgeNothing, 'info');
            return;
        }
        showConfirmModal({
            title: MSG.purgeTitle,
            body: '<p class="mb-0">' + escapeHtml(MSG.purgeBody.replace('%s', UNREFERENCED)) + '</p>',
            confirmLabel: MSG.purge,
            confirmClass: 'btn-danger',
            cancelLabel: MSG.cancel,
            onConfirm: function () {
                // No rendered form behind this action: it takes the CSRF token as a header.
                fetch(baseurl + '/eventReports/purgeUnusedPictures', {
                    method: 'POST',
                    credentials: 'same-origin',
                    headers: {
                        'X-Requested-With': 'XMLHttpRequest',
                        'X-CSRF-Token': getCsrfToken()
                    }
                })
                    .then(function (r) {
                        return r.json().catch(function () { return {}; })
                            .then(function (data) { return { ok: r.ok, data: data }; });
                    })
                    .then(function (res) {
                        if (!res.ok || !res.data.saved) {
                            showToast(res.data.errors || res.data.message || MSG.purgeFail, 'danger');
                            return;
                        }
                        showToastAfterReload(MSG.purgeDone, 'success');
                        window.location.reload();
                    })
                    .catch(function () { showToast(MSG.purgeFail, 'danger'); });
            }
        });
    };

    // setFileAlias only takes the form it renders, so fetch it for its tokens.
    function saveAlias(form) {
        var button = form.querySelector('[type="submit"]');
        var alias = form.querySelector('input').value;
        button.disabled = true;
        fetch(baseurl + '/eventReports/setFileAlias', {
            credentials: 'same-origin',
            headers: { 'X-Requested-With': 'XMLHttpRequest' }
        })
            .then(function (r) {
                if (!r.ok) { throw new Error(r.statusText); }
                return r.text();
            })
            .then(function (html) {
                var aliasForm = new DOMParser().parseFromString(html, 'text/html').querySelector('form');
                if (!aliasForm) { throw new Error(MSG.aliasFail); }
                var params = new URLSearchParams();
                aliasForm.querySelectorAll('input[name], select[name], textarea[name]').forEach(function (el) {
                    if (el.type === 'submit' || el.type === 'button'
                        || ((el.type === 'checkbox' || el.type === 'radio') && !el.checked)) {
                        return;
                    }
                    var value = el.value;
                    if (el.name === 'data[EventReport][filename]') { value = form.dataset.filename; }
                    if (el.name === 'data[EventReport][alias]') { value = alias; }
                    params.append(el.name, value);
                });
                return fetch(aliasForm.getAttribute('action'), {
                    method: 'POST',
                    credentials: 'same-origin',
                    // No JSON Accept: the action renders its form before answering.
                    headers: {
                        'X-Requested-With': 'XMLHttpRequest',
                        'Content-Type': 'application/x-www-form-urlencoded'
                    },
                    body: params.toString()
                });
            })
            .then(function (r) {
                return r.json().catch(function () { return {}; })
                    .then(function (data) { return { ok: r.ok, data: data }; });
            })
            .then(function (res) {
                if (!res.ok || !res.data.saved) {
                    showToast(res.data.errors || res.data.message || MSG.aliasFail, 'danger');
                    return;
                }
                showToast(MSG.aliasDone, 'success');
            })
            .catch(function (e) { showToast(MSG.aliasFail + ': ' + e.message, 'danger'); })
            .finally(function () { button.disabled = false; });
    }

    document.addEventListener('submit', function (e) {
        var form = e.target.closest && e.target.closest('form.mip-alias');
        if (!form) { return; }
        e.preventDefault();
        saveAlias(form);
    });
}());
</script>
