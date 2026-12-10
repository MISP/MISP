<?php
$indexUrl = $this->Html->url(['action' => 'index']);
$title = __('Import tag collections');
$description = __('Paste a tag collection export from this or another MISP instance, or load the exported file.');
// Opened from the index's header as a modal; opened directly, it is a page
$isModal = !empty($ajax);

if (!$isModal) {
    $this->set('headerTitle', $title);
    $this->set('headerDescription', $description);
    $this->set('headerBreadcrumb', [
        ['label' => __('Tag Collections'), 'url' => $indexUrl],
        __('Import'),
    ]);
    echo '<div class="container-fluid pb-4"><div class="card shadow-sm mx-auto" style="max-width: 56rem">';
}

echo $this->Form->create('TagCollection', [
    'url' => ['action' => 'import'],
    'id' => 'tagCollectionImportForm',
    'novalidate' => true,
]);
?>

<?php if ($isModal): ?>
<?= $this->element('genericElementsBS5/Forms/modal_header', [
    'accent' => 'primary',
    'eyebrow' => __('Tag Collections'),
    'title' => $title,
    'description' => $description,
    'icon' => 'fas fa-file-import',
]) ?>
<?php endif; ?>

<div class="p-3 p-md-4">
    <div class="d-flex flex-column gap-4">

        <?= $this->element('genericElementsBS5/Forms/json_field', [
            'field' => 'json',
            'label' => __('Tag collection JSON'),
            'required' => true,
            'id' => 'TagCollectionImportJson',
            'rows' => 14,
            'minHeight' => '280px',
            'placeholder' => "[\n    {\n        \"TagCollection\": {\n"
                . "            \"uuid\": \"…\",\n            \"name\": \"…\",\n"
                . "            \"description\": \"…\",\n            \"all_orgs\": false\n"
                . "        },\n        \"TagCollectionTag\": [\n"
                . "            {\"Tag\": {\"name\": \"tlp:green\", \"colour\": \"#33ff00\"}}\n"
                . "        ]\n    }\n]",
            'hint' => __('One collection or a list of them, as the tag collection export writes them.'),
            'preview' => true,
            'previewLabel' => __('What will be imported'),
        ]) ?>

        <div class="w-100">
            <?= $this->element('genericElementsBS5/Forms/section_label', [
                'label' => __('Or load the exported file'),
                'for' => 'TagCollectionImportFile',
            ]) ?>
            <?php /* No name: the file is read into the box above, never posted. */ ?>
            <input type="file" id="TagCollectionImportFile" class="form-control bg-light"
                   accept=".json,application/json">
            <?= $this->element('genericElementsBS5/Forms/field_hint', [
                'text' => __('Its content replaces what is in the box above, so it can be checked before the import.'),
            ]) ?>
        </div>

    </div>

    <?= $this->element('genericElementsBS5/Forms/modal_footer', [
        'hint' => __('A collection whose uuid already exists on this instance is skipped.'),
        'cancel' => $isModal ? [] : [
            'label' => __('Cancel'),
            'href' => $indexUrl,
            'attrs' => [],
        ],
        'submit' => ['label' => __('Import'), 'icon' => 'fas fa-file-import'],
    ]) ?>
</div>

<?= $this->Form->end() ?>

<?php if (!$isModal): ?>
</div>
</div>
<?php endif; ?>

<script>
(function () {
    var L = <?= JsonTool::encodeForScript([
        'empty' => __('Add at least one tag collection to import.'),
        'notExport' => __('This is not a tag collection export: each entry needs a "TagCollection" object.'),
        'entryShape' => __('Entry %s carries no "TagCollection" object.'),
        'unreadable' => __('The file could not be read.'),
        'ready' => __('%s to import'),
        'tags' => __('%s tag(s)'),
        'clusters' => __('%s cluster(s)'),
        'allOrgs' => __('All orgs'),
        'noName' => __('(unnamed)'),
    ]) ?>;

    var input = document.getElementById('TagCollectionImportJson');
    var fileInput = document.getElementById('TagCollectionImportFile');
    if (!input) { return; }
    var submit = input.form.querySelector('[type="submit"]');

    function badge(text, kind) {
        var span = document.createElement('span');
        span.className = 'badge flex-shrink-0 ' + kind;
        span.style.fontSize = '.6rem';
        span.textContent = text;
        return span;
    }

    function tagNames(entry) {
        var names = [];
        (Array.isArray(entry.TagCollectionTag) ? entry.TagCollectionTag : []).forEach(function (tct) {
            if (tct && tct.Tag && tct.Tag.name) { names.push(String(tct.Tag.name).trim()); }
        });
        return names;
    }

    function clusterCount(entry) {
        var count = 0;
        (Array.isArray(entry.Galaxy) ? entry.Galaxy : []).forEach(function (galaxy) {
            if (galaxy && Array.isArray(galaxy.GalaxyCluster)) { count += galaxy.GalaxyCluster.length; }
        });
        return count;
    }

    function buildRow(entry) {
        var collection = entry.TagCollection;
        var row = document.createElement('div');
        row.className = 'd-flex align-items-center gap-2 px-2 py-2 border-bottom';

        var body = document.createElement('div');
        body.className = 'flex-fill';
        body.style.minWidth = '0';

        var name = document.createElement('div');
        name.className = 'fw-semibold text-truncate';
        name.style.fontSize = '.8rem';
        name.textContent = collection.name || L.noName;
        body.appendChild(name);

        var names = tagNames(entry);
        var meta = document.createElement('div');
        meta.className = 'text-muted font-monospace text-truncate';
        meta.style.fontSize = '.72rem';
        meta.textContent = [collection.uuid, names.join(', ')].filter(Boolean).join(' · ');
        meta.title = names.join('\n');
        body.appendChild(meta);
        row.appendChild(body);

        if (collection.all_orgs === true || collection.all_orgs === 1 || collection.all_orgs === '1') {
            row.appendChild(badge(L.allOrgs, 'text-bg-light border'));
        }
        row.appendChild(badge(L.tags.replace('%s', names.length), 'text-bg-light border'));
        var clusters = clusterCount(entry);
        if (clusters) {
            row.appendChild(badge(L.clusters.replace('%s', clusters), 'text-bg-light border'));
        }
        return row;
    }

    /* TagCollection::import() takes one export entry on its own, or a list. */
    function toEntries(parsed) {
        if (Array.isArray(parsed)) { return parsed; }
        return parsed && typeof parsed === 'object' && 'TagCollection' in parsed ? [parsed] : null;
    }

    function findProblem(entries) {
        if (entries === null) { return L.notExport; }
        if (!entries.length) { return L.empty; }
        for (var i = 0; i < entries.length; i++) {
            var entry = entries[i];
            if (!entry || typeof entry !== 'object' || !entry.TagCollection
                || typeof entry.TagCollection !== 'object' || Array.isArray(entry.TagCollection)) {
                return L.entryShape.replace('%s', '#' + (i + 1));
            }
        }
        return null;
    }

    input.addEventListener('misp:json-change', function (e) {
        var field = e.detail.field;
        if (submit) { submit.disabled = false; }
        if (!e.detail.valid) {
            field.setPreview(null);
            return;
        }
        var entries = toEntries(e.detail.parsed);
        var problem = findProblem(entries);
        if (problem) {
            field.setProblem(problem);
            field.setPreview(null);
            if (submit) { submit.disabled = true; }
            return;
        }
        var list = document.createElement('div');
        entries.forEach(function (entry) { list.appendChild(buildRow(entry)); });
        field.setStatus('success', L.ready.replace('%s', entries.length));
        field.setPreview(list);
    });

    if (fileInput) {
        fileInput.addEventListener('change', function () {
            var file = fileInput.files && fileInput.files[0];
            if (!file) { return; }
            var reader = new FileReader();
            reader.onload = function () {
                input.value = String(reader.result || '');
                if (input.jsonField) { input.jsonField.refresh(); }
                input.focus();
            };
            reader.onerror = function () {
                if (typeof showToast === 'function') { showToast(L.unreadable, 'danger'); }
            };
            reader.readAsText(file);
        });
    }

    if (input.jsonField) { input.jsonField.refresh(); }
})();
</script>
