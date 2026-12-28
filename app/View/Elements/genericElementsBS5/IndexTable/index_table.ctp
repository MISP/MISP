<?php
$data = $scaffold_data['data'];
$Paginator = $this->Paginator;

if (!empty($data['paginatorOptions'])) {
    $Paginator->options($data['paginatorOptions']);
}

$dblclickUrl = (!empty($data['row_dblclick_url']) && !empty($data['primary_id_path']))
    ? $data['row_dblclick_url']
    : null;
$tableId = 'tbl-' . dechex(mt_rand());

$rows = '';

$tableFields = array_filter($data['fields'], function($field) {
    if (empty($field['display_in'])) {
        return true;
    }
    return in_array('table', $field['display_in']);
});

foreach ($data['data'] as $k => $data_row) {

    $primary = !empty($data['primary_id_path']) ? Hash::get($data_row, $data['primary_id_path']) : null;
    // row_dblclick_url: a template with %id%, or a Closure building it from the row
    $viewUrl = null;
    if ($dblclickUrl !== null && $primary !== null && $primary !== '') {
        $viewUrl = $dblclickUrl instanceof Closure
            ? ((string)$dblclickUrl($data_row) ?: null)
            : str_replace('%id%', rawurlencode((string)$primary), $dblclickUrl);
    }

    $rowClass = '';
    if (!empty($data['row_class_callable']) && is_callable($data['row_class_callable'])) {
        $rowClass = call_user_func($data['row_class_callable'], $data_row);
    }

    /*
     * `row_data_callable` returns name => value pairs to hang on the <tr>
     * as `data-` attributes. A row that has to be matched on several
     * independent keys at once — the Value Intelligence's facet rail filters on
     * type and organisation and tag together — cannot express that as a
     * class string without the reader parsing class names back into
     * fields. Names are restricted to what may follow `data-`; absent for
     * every existing caller.
     */
    $rowData = array();
    if (!empty($data['row_data_callable']) && is_callable($data['row_data_callable'])) {
        $rowData = (array)call_user_func($data['row_data_callable'], $data_row);
    }

    // For extending/extended View
    $rowStyle = '';
    if (!empty($data['row_style_callable']) && is_callable($data['row_style_callable'])) {
        $rowStyle = call_user_func($data['row_style_callable'], $data_row);
    }
    // HTML placed at the start of the row's first cell
    $rowMarker = '';
    if (!empty($data['row_marker_callable']) && is_callable($data['row_marker_callable'])) {
        $rowMarker = (string)call_user_func($data['row_marker_callable'], $data_row);
    }
    // HTML placed after the row: a <tr> of its own, such as a detail row it opens
    $rowAfter = '';
    if (!empty($data['row_after_callable']) && is_callable($data['row_after_callable'])) {
        $rowAfter = (string)call_user_func($data['row_after_callable'], $data_row);
    }

    $row = '<tr data-row-id="' . h($k) . '"';
    if (!empty($primary)) {
        $row .= ' data-primary-id="' . h($primary) . '"';
    }
    if ($viewUrl !== null) {
        $row .= ' data-view-url="' . h($viewUrl) . '"';
    }
    foreach ($rowData as $name => $value) {
        $name = strtolower(preg_replace('/[^A-Za-z0-9-]/', '', (string)$name));
        if ($name === '' || $value === null) {
            continue;
        }
        $row .= ' data-' . $name . '="' . h($value) . '"';
    }
    if ($rowClass !== '') {
        $row .= ' class="' . h($rowClass) . '"';
    }
    if ($rowStyle !== '') {
        $row .= ' style="' . h($rowStyle) . '"';
    }
    $row .= '>';

    $row .= $this->element(
        'genericElementsBS5/IndexTable/row',
        [
            'k' => $k,
            'row' => $data_row,
            'fields' => $tableFields,
            'options' => $data['options'] ?? [],
            'actions' => $data['actions'] ?? [],
            'primary' => $primary,
            'viewUrl' => $viewUrl,
            'marker' => $rowMarker,
        ]
    );

    $row .= '</tr>' . $rowAfter;

    $rows .= $row;
}
?>

<?php if (empty($data['data'])): ?>

<div class="d-flex flex-column align-items-center text-secondary py-5">
    <i class="fas fa-inbox fa-2x d-block mb-2"></i>
    <?= h($data['empty_message'] ?? __('No items to display')) ?>
</div>

<?php else: ?>

<div class="table-responsive table-scroll" <?php if (!empty($data['scroll_region_label'])): ?>
     role="region" tabindex="0" aria-label="<?= h($data['scroll_region_label']) ?>"<?php endif; ?>>
    <table id="<?= h($tableId) ?>" class="table table-hover align-middle mb-0 ix-table<?= empty($data['table_class']) ? '' : ' ' . h($data['table_class']) ?>"
        <?= $dblclickUrl !== null ? 'data-dblclick-url="' . h($dblclickUrl) . '"' : '' ?>>

        <?= $this->element(
            'genericElementsBS5/IndexTable/headers',
            [
                'fields' => $tableFields,
                'paginator' => $Paginator,
                'actions' => !empty($data['actions'])
            ]
        ); ?>

        <tbody>
            <?= $rows ?>
        </tbody>

    </table>
</div>

<?php endif; ?>

<?php if ($dblclickUrl !== null): ?>
<script>
// Delegated once: the filter bar swaps tables in without running their scripts.
// A row or a card opens its entry, unless the double click lands on a control.
(function () {
    if (window.__ixRowDblclick) return;
    window.__ixRowDblclick = true;
    var own = 'a, button, input, select, textarea, label, .dropdown, .dropdown-menu, .dk-sel, [data-on-demand]';
    document.addEventListener('dblclick', function (e) {
        if (!e.target.closest) return;
        var row = e.target.closest('table[data-dblclick-url] > tbody > tr[data-view-url]');
        var item = row || e.target.closest('.idx-card-col[data-view-url]');
        if (!item || e.target.closest(own) || (row && e.target.closest('td:first-child'))) return;
        window.location.href = item.dataset.viewUrl;
    });
}());
</script>
<?php endif; ?>
