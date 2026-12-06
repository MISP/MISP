<?php
$list = $noticelist['Noticelist'];
$noticelistId = (int)$list['id'];
$viewPath = '/noticelists/view/' . $noticelistId;

$this->set('headerTitle', $list['name']);
$this->set('headerDescription', h(trim($list['expanded_name'] ?? '') !== '' ? $list['expanded_name'] : __('Noticelist entries')));
$this->set('headerIdentity', ['id' => $noticelistId]);
$this->set('headerBreadcrumb', [
    ['label' => __('Noticelists'), 'url' => '/noticelists/index'],
    ['label' => $list['name'], 'url' => $viewPath],
    __('Preview entries'),
]);
$this->set('headerActions', [
    [
        'type' => 'navigate',
        'label' => __('Back to noticelist'),
        'icon' => 'arrow-left',
        'url' => $baseurl . $viewPath,
    ],
]);

$chips = function ($items, $class) {
    $out = '';
    foreach ((array)$items as $item) {
        if (is_array($item)) {
            continue;
        }
        $out .= '<span class="badge rounded-pill fw-normal ne-chip ' . $class . '">' . h($item) . '</span>';
    }
    return $out === '' ? '' : '<div class="d-flex flex-wrap gap-1">' . $out . '</div>';
};
$chipField = function ($key, $class) use ($chips) {
    return function ($row) use ($chips, $key, $class) {
        return $chips($row['data'][$key] ?? [], $class);
    };
};

$fields = [
    [
        'name' => __('Scope'),
        'element' => 'custom',
        'function' => $chipField('scope', 'border bg-body-tertiary text-body-emphasis'),
    ],
    [
        'name' => __('Field'),
        'element' => 'custom',
        'function' => $chipField('field', 'border bg-body-tertiary text-body-emphasis font-monospace'),
    ],
    [
        'name' => __('Value'),
        'element' => 'custom',
        'function' => $chipField('value', 'bg-primary-subtle text-primary-emphasis border border-primary-subtle'),
    ],
    [
        'name' => __('Tags'),
        'element' => 'custom',
        'function' => $chipField('tags', 'border bg-body text-body-secondary font-monospace'),
    ],
    [
        'name' => __('Message'),
        'element' => 'custom',
        'class' => 'ne-message',
        'function' => function ($row) {
            $messages = $row['data']['message'] ?? [];
            if (!is_array($messages)) {
                $messages = ['' => $messages];
            }
            $out = '';
            foreach ($messages as $lang => $message) {
                if (is_array($message)) {
                    continue;
                }
                $out .= '<div class="d-flex gap-2 align-items-start">';
                if (is_string($lang) && $lang !== '') {
                    $out .= '<span class="badge rounded-pill border bg-body text-body-secondary fw-normal text-uppercase">' . h($lang) . '</span>';
                }
                $out .= '<span class="text-break">' . h($message) . '</span></div>';
            }
            return $out === '' ? '' : '<div class="d-flex flex-column gap-1">' . $out . '</div>';
        },
    ],
];

?>
<style>
    #preview_entries_container_content .table-scroll { height: auto; max-height: 90vh; }
    #preview_entries_container_content .ix-table td { vertical-align: top; padding-top: 8px; padding-bottom: 8px; }
    #preview_entries_container_content .ne-chip { white-space: nowrap; word-break: normal; }
    #preview_entries_container_content td.ne-message { width: 45%; min-width: 24rem; }
</style>
<?php
$paging = $this->Paginator->params() ?: [];
$total = (int)($paging['count'] ?? 0);
$rows = count($data);

echo $this->element('genericElementsBS5/IndexTable/scaffold', [
    'scaffold_data' => [
        'data' => [
            'data' => $data,
            'fields' => $fields,
            'card_view' => false,
            'paginatorOptions' => ['url' => [$noticelistId]],
            // CustomPaginationTool's `current` is the first record, not the page size Paginator::counter() expects.
            'skip_pagination' => true,
            'empty_message' => $total > 0 ? __('No entries on this page.') : __('This noticelist has no entries.'),
        ],
        'containerId' => 'preview_entries_container',
    ],
    'item_url' => '/noticelists/preview_entries/' . $noticelistId,
]);

$paged = (int)($paging['pageCount'] ?? 0) > 1;
if ($rows > 0 || $paged):
    $first = max(1, ((int)($paging['page'] ?? 1) - 1) * (int)($paging['limit'] ?? 0) + 1);
?>
<div class="container-fluid">
    <div class="d-flex justify-content-between align-items-center flex-wrap gap-3 mb-4 small text-body-secondary">
        <span><?php if ($rows > 0): ?><?= sprintf(
            h(__('Showing %s–%s of %s')),
            h(number_format($first)),
            h(number_format($first + $rows - 1)),
            '<b>' . h(number_format($total)) . '</b>'
        ) ?><?php endif; ?></span>
        <?php if ($paged): ?>
            <?= $this->element('genericElementsBS5/IndexTable/pagination_nav', ['maxPages' => 5, 'size' => 'sm']) ?>
        <?php endif; ?>
    </div>
</div>
<?php endif; ?>
