<?php
$indexUrl = $this->Html->url(['action' => 'index']);
$title = __('Import feeds');
$description = __('Paste MISP feed metadata from an export. Each new URL is imported once.');

if (!$isModal) {
    $this->set('headerTitle', $title);
    $this->set('headerDescription', h($description));
    $this->set('headerBreadcrumb', [
        ['label' => __('Feeds'), 'url' => $indexUrl],
        $title,
    ]);
}
?>

<?php if (!$isModal): ?>
<div class="container-fluid pb-4">
<div class="card shadow-sm mx-auto" style="max-width: 56rem">
<?php endif; ?>

<?= $this->Form->create('Feed', [
    'url' => ['action' => 'importFeeds'],
    'id' => 'feedImportForm',
    'novalidate' => true,
]) ?>

<?php if ($isModal): ?>
    <?= $this->element('genericElementsBS5/Forms/modal_header', [
        'eyebrow' => __('Feeds'),
        'title' => $title,
        'description' => $description,
        'titleIcon' => 'fas fa-file-import',
        'icon' => 'fas fa-rss',
    ]) ?>
<?php endif; ?>

<div class="p-3 p-md-4">
    <?php if ($importError !== null): ?>
        <div class="alert alert-danger" role="alert"><?= h($importError) ?></div>
    <?php endif; ?>

    <?= $this->element('genericElementsBS5/Forms/json_field', [
        'field' => 'json',
        'label' => __('Feed metadata'),
        'required' => true,
        'id' => 'FeedImportJson',
        'rows' => 10,
        'placeholder' => "{\n    \"Feed\": {\n        \"name\": \"Example feed\",\n"
            . "        \"provider\": \"Example\",\n        \"url\": \"https://example.org/feed\",\n"
            . "        \"source_format\": \"misp\"\n    }\n}",
        'hint' => __('You can paste one feed object or an array of feed objects.'),
        'preview' => true,
        'previewLabel' => __('Import preview'),
    ]) ?>

    <?= $this->element('genericElementsBS5/Forms/modal_footer', [
        'metaHtml' => '<span id="feedImportSummary" role="status"></span>',
        'cancel' => $isModal ? ['label' => __('Cancel')] : [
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
    const existing = new Set(<?= JsonTool::encodeForScript(array_values($existingFeedUrls)) ?: '[]' ?>);
    const labels = <?= JsonTool::encodeForScript([
        'empty' => __('Add at least one feed to import.'),
        'entryShape' => __('Entry %s must include a Feed object.'),
        'entryUrl' => __('Entry %s must include a feed URL.'),
        'ready' => __('Ready to import'),
        'nothingNew' => __('Nothing new to import'),
        'summary' => __('New: %s · Skipped: %s'),
        'new' => __('New'),
        'known' => __('Already configured'),
        'duplicate' => __('Repeated URL'),
        'noName' => __('Unnamed feed'),
    ]) ?>;

    const input = document.getElementById('FeedImportJson');
    const summary = document.getElementById('feedImportSummary');
    const submit = input.form.querySelector('[type="submit"]');

    function previewRow(feed, state) {
        const row = document.createElement('li');
        row.className = 'list-group-item d-flex gap-2 align-items-start justify-content-between';

        const source = document.createElement('div');
        source.className = 'text-break';
        const name = document.createElement('div');
        name.className = 'fw-semibold';
        name.textContent = feed.name || labels.noName;
        const meta = document.createElement('div');
        meta.className = 'text-body-secondary small';
        meta.textContent = [feed.provider, feed.source_format, feed.url].filter(Boolean).join(' · ');
        source.append(name, meta);

        const status = document.createElement('span');
        status.className = 'badge flex-shrink-0 ' + (state === 'new' ? 'text-bg-success' : 'text-bg-secondary');
        status.textContent = labels[state];
        row.append(source, status);
        return row;
    }

    function problem(entries) {
        if (!entries.length) {
            return labels.empty;
        }
        for (const [index, entry] of entries.entries()) {
            if (!entry || !entry.Feed || typeof entry.Feed !== 'object' || Array.isArray(entry.Feed)) {
                return labels.entryShape.replace('%s', index + 1);
            }
            if (typeof entry.Feed.url !== 'string' || entry.Feed.url.trim() === '') {
                return labels.entryUrl.replace('%s', index + 1);
            }
        }
        return null;
    }

    submit.disabled = true;
    input.addEventListener('misp:json-change', function (event) {
        const {field, valid, parsed} = event.detail;
        submit.disabled = true;
        summary.textContent = '';
        if (!valid) {
            field.setPreview(null);
            return;
        }

        const entries = Array.isArray(parsed) ? parsed : [parsed];
        const issue = problem(entries);
        if (issue) {
            field.setProblem(issue);
            field.setPreview(null);
            return;
        }

        const seen = new Set();
        const list = document.createElement('ul');
        list.className = 'list-group list-group-flush';
        let newCount = 0;
        for (const {Feed: feed} of entries) {
            const url = feed.url.trim();
            const state = existing.has(url) ? 'known' : seen.has(url) ? 'duplicate' : 'new';
            if (state === 'new') {
                newCount++;
            }
            seen.add(url);
            list.append(previewRow(feed, state));
        }

        submit.disabled = newCount === 0;
        summary.textContent = labels.summary.replace('%s', newCount).replace('%s', entries.length - newCount);
        field.setStatus(newCount ? 'success' : 'secondary', newCount ? labels.ready : labels.nothingNew);
        field.setPreview(list);
    });

    input.form.addEventListener('submit', function (event) {
        if (submit.disabled) {
            event.preventDefault();
            input.focus();
        }
    });
    if (input.jsonField) {
        input.jsonField.refresh();
    }
})();
</script>
