<?php
/**
 * A search box and a subject picker over a list of modules, drawn once the
 * list is too long to read. Both only hide rows, and a ticked row stays.
 *
 * The list, `#$listId`, comes after this and holds one `[data-module-row]`
 * per module, with the lowercase text to search in `data-text` and its
 * topics as JSON in `data-topics`, and a hidden `[data-module-none]`.
 *
 * @var string $listId
 * @var array $modules Each `name`, `description`, `topics`
 */
App::uses('ModuleTopics', 'Tools');
if (count($modules) <= ModuleTopics::SHORT_LIST) {
    return;
}
$subjects = ModuleTopics::narrowing(array_column($modules, 'topics'));
?>
<div class="d-flex gap-2 mb-2" id="<?= h($listId) ?>-filter">
    <input type="search" class="form-control form-control-sm" data-module-search
           placeholder="<?= h(__('Filter modules…')) ?>"
           aria-label="<?= h(__('Filter modules…')) ?>" autocomplete="off">
    <?php if (!empty($subjects)): ?>
        <select class="form-select form-select-sm" style="max-width:17rem;" data-module-subject
                aria-label="<?= h(__('Subject')) ?>">
            <option value=""><?= h(__('Any subject')) ?></option>
            <?php foreach ($subjects as $subject): ?>
                <option value="<?= h($subject) ?>"><?= h($subject) ?></option>
            <?php endforeach; ?>
        </select>
    <?php endif; ?>
</div>
<script>
(function () {
    var bar = document.getElementById(<?= json_encode($listId . '-filter') ?>);
    var search = bar.querySelector('[data-module-search]');
    var subject = bar.querySelector('[data-module-subject]');

    function apply() {
        var list = document.getElementById(<?= json_encode($listId) ?>);
        var words = search.value.trim().toLowerCase().split(/\s+/);
        var topic = subject ? subject.value : '';
        var shown = 0;
        list.querySelectorAll('[data-module-row]').forEach(function (row) {
            var match = words.every(function (word) { return row.dataset.text.indexOf(word) !== -1; })
                && (topic === '' || JSON.parse(row.dataset.topics).indexOf(topic) !== -1);
            var ticked = row.querySelector('input[type=checkbox]:checked');
            row.classList.toggle('d-none', !match && !ticked);
            shown += match || ticked ? 1 : 0;
        });
        list.querySelector('[data-module-none]').classList.toggle('d-none', shown !== 0);
    }

    search.addEventListener('input', apply);
    search.addEventListener('keydown', function (e) {
        if (e.key === 'Enter') {
            e.preventDefault();
        }
    });
    if (subject) {
        subject.addEventListener('change', apply);
    }
})();
</script>
