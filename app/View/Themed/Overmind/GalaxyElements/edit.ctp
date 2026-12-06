<?php
/*
 * Every element of a cluster, edited as keys of values or as the JSON document
 * the JSON tab shows (galaxy-element-editor.js). Saving replaces the set.
 */
$clusterId = (int)$cluster['id'];
$galaxyName = $galaxy['name'] ?? $galaxy['type'] ?? '';
$palette = $this->GalaxyColour->palette($galaxyName);
$assetVersion = h($queryVersion ?? '');

$editorData['labels'] = [
    'keys' => [__('%s key'), __('%s keys')],
    'values' => [__('%s value'), __('%s values')],
    'clusters' => [__('used by %s cluster'), __('used by %s clusters')],
    'inCluster' => __('in this cluster'),
    'keyPlaceholder' => __('Key, e.g. synonyms'),
    'newKey' => __('New key "%s"'),
    'valueOf' => __('A value of %s'),
    'remove' => __('Remove this value'),
    'restore' => __('Bring this value back'),
    'addValue' => __('Add a value to %s'),
    'valueShort' => __('Value'),
    'renameKey' => __('Rename the key'),
    'dropKey' => __('Remove the key and its values'),
    'restoreKey' => __('Bring the key and its values back'),
    'restoreShort' => __('Restore'),
    'flagNew' => __('new'),
    'flagEdited' => __('edited'),
    'flagRemoved' => __('removed'),
    'flagRemovedTitle' => __('Dropped when you save'),
    'flagEmptied' => __('empty'),
    'flagEmptiedTitle' => __('An empty value is dropped when you save'),
    'flagDup' => __('repeated'),
    'flagDupTitle' => __('Already listed under this key; saved once'),
    'keyRequired' => __('Pick or type a key first.'),
    'valueRequired' => __('Type a value to add.'),
    'noChanges' => __('No changes yet'),
    'added' => __('%s added'),
    'removed' => __('%s removed'),
    'edited' => __('%s edited'),
    'reordered' => __('Changed'),
    'jsonObject' => __('The document has to be a JSON object of keys.'),
    'invalidJson' => __('Fix the JSON first: it does not parse.'),
    'saved' => __('Elements saved.'),
    'saveFailed' => __('Could not save the elements.'),
    'requestFailed' => __('Request failed — please try again.'),
    'discard' => __('Discard the unsaved changes to the elements?'),
];

echo $this->element('genericElementsBS5/Forms/modal_header', [
    'accent' => 'galaxy',
    'eyebrow' => __('Galaxy cluster elements'),
    'title' => __('Edit elements'),
    'titleIcon' => 'fas fa-list-ul',
    'description' => $cluster['value'] ?? '',
    'icon' => 'misp-icon misp-icon-galaxy misp-simple',
]);
?>
<link rel="stylesheet" href="<?= h($baseurl) ?>/css/galaxy-element-editor.css?v=<?= $assetVersion ?>">

<div class="p-4 pt-3">
<div class="gee" data-gee
     data-url="<?= h($baseurl . '/galaxy_elements/edit/' . $clusterId) ?>"
     data-cluster-url="<?= h($baseurl . '/galaxy_clusters/view/' . $clusterId) ?>"
     style="--gee-tint:<?= h($palette['tintBg']) ?>;--gee-ink:<?= h($palette['tintIcon']) ?>;">

    <div class="gee-bar">
        <div class="gee-summary" data-gee-summary aria-live="polite"></div>
        <label class="gee-filter" data-gee-filter-wrap hidden>
            <i class="fas fa-magnifying-glass" aria-hidden="true"></i>
            <input type="search" data-gee-filter placeholder="<?= h(__('Filter keys and values')) ?>"
                   aria-label="<?= h(__('Filter keys and values')) ?>" autocomplete="off">
        </label>
        <div class="gee-views" role="group" aria-label="<?= h(__('Edit as')) ?>">
            <button type="button" class="gee-view active" data-gee-view="form" aria-pressed="true">
                <i class="fas fa-list-ul" aria-hidden="true"></i><span><?= __('Form') ?></span>
            </button>
            <button type="button" class="gee-view" data-gee-view="json" aria-pressed="false">
                <i class="fas fa-code" aria-hidden="true"></i><span><?= __('JSON') ?></span>
            </button>
        </div>
    </div>

    <div class="gee-pane" data-gee-pane="form">
        <form class="gee-add" data-gee-add autocomplete="off" novalidate>
            <div class="gee-add-row">
                <div class="gee-add-key">
                    <select data-gee-add-key aria-label="<?= h(__('Key')) ?>"></select>
                </div>
                <input type="text" class="gee-add-value" data-gee-add-value list="geeValueHints"
                       placeholder="<?= h(__('Value')) ?>" aria-label="<?= h(__('Value')) ?>" spellcheck="false">
                <datalist id="geeValueHints" data-gee-values></datalist>
                <button type="submit" class="btn btn-sm gee-add-btn">
                    <i class="fas fa-plus" aria-hidden="true"></i><span><?= __('Add') ?></span>
                </button>
            </div>
            <div class="gee-add-error" data-gee-add-error role="alert" hidden></div>
            <div class="gee-add-hint">
                <?= __('Pick a key the galaxy already uses or type a new one. Paste several lines to add one value per line.') ?>
            </div>
        </form>

        <div class="gee-groups" data-gee-groups></div>
        <div class="gee-empty" data-gee-empty hidden>
            <i class="fas fa-list-ul" aria-hidden="true"></i>
            <span><?= __('No element yet. Add the first one above.') ?></span>
        </div>
        <div class="gee-empty" data-gee-nomatch hidden>
            <i class="fas fa-magnifying-glass" aria-hidden="true"></i>
            <span><?= __('No key or value matches.') ?></span>
        </div>
    </div>

    <div class="gee-pane gee-json" data-gee-pane="json" data-gee-json hidden>
        <?= $this->element('genericElementsBS5/Forms/json_field', [
            'field' => false,
            'accent' => 'galaxy',
            'label' => __('Elements as JSON'),
            'shape' => 'object',
            'id' => 'geeJson',
            'rows' => 16,
            'minHeight' => '320px',
            'placeholder' => "{\n    \"synonyms\": [\"…\"],\n    \"refs\": [\"https://…\"]\n}",
            'hint' => __('This is the whole element set: a value you take out here is removed from the cluster. Keys joined with a dot nest, as on the JSON tab.'),
        ]) ?>
    </div>
</div>

<?= $this->element('genericElementsBS5/Forms/modal_footer', [
    'accent' => 'galaxy',
    'isEdit' => true,
    'metaHtml' => '<span class="gee-changes" data-gee-changes></span>'
        . '<span class="gee-note" title="' . h(__('Saving replaces the cluster\'s elements with this list and leaves the cluster unpublished.')) . '">'
        . '<i class="fas fa-circle-info" aria-hidden="true"></i>' . h(__('Saved unpublished')) . '</span>',
    'submit' => [
        'label' => __('Save elements'),
        'icon' => 'fas fa-floppy-disk',
        'type' => 'button',
        'disabled' => true,
        'attrs' => ['data-gee-save' => '1', 'title' => __('Save (Ctrl+Enter)')],
    ],
]) ?>
</div>

<script type="application/json" data-gee-data><?= json_encode($editorData, JSON_HEX_TAG | JSON_HEX_AMP | JSON_HEX_APOS | JSON_HEX_QUOT | JSON_UNESCAPED_UNICODE) ?></script>
<script>
(function () {
    var start = function () {
        var root = document.querySelector('[data-gee]:not([data-gee-mounted])');
        var payload = document.querySelector('script[data-gee-data]');
        if (!root || !payload) {
            return;
        }
        root.setAttribute('data-gee-mounted', '1');
        if (window.initJsonFields) {
            initJsonFields(root);
        }
        GalaxyElementEditor.mount(root, JSON.parse(payload.textContent));
    };
    var load = function () {
        if (window.GalaxyElementEditor) {
            start();
            return;
        }
        var script = document.createElement('script');
        script.src = <?= json_encode($baseurl . '/js/galaxy-element-editor.js?v=' . ($queryVersion ?? '')) ?>;
        script.onload = start;
        document.head.appendChild(script);
    };
    if (document.readyState === 'loading') {
        document.addEventListener('DOMContentLoaded', load);
    } else {
        load();
    }
})();
</script>
