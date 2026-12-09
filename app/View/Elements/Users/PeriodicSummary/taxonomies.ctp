<?php
/**
 * The body of the Taxonomies card: per namespace the tags the summary's
 * events carry, what each means in its taxonomy and how many events carry
 * it; tags of no taxonomy close the card.
 *
 * @var array $card RailCard::element(), its data:
 *   tags       restSearch context's tags, namespace => entries
 *   tagCounts  tag name => events carrying it
 *   tagHref    callable(string $name): string, the events carrying a tag
 *   fold       entries shown before the rest of a namespace folds
 *   groups     namespaces shown before the rest fold
 */
$data = $card['data'];
$counts = $data['tagCounts'];
$tagHref = $data['tagHref'];
$fold = (int)($data['fold'] ?? 6);
$groupFold = (int)($data['groups'] ?? 8);
$countOf = function (array $entry) use ($counts) {
    return (int)($counts[$entry['Tag']['name'] ?? ''] ?? 0);
};
$byCount = function (array $a, array $b) use ($countOf) {
    $order = $countOf($b) <=> $countOf($a);
    return $order !== 0 ? $order : strcmp($a['Tag']['name'], $b['Tag']['name']);
};
$chipOptions = [
    'href' => function ($source) use ($tagHref) {
        return $tagHref($source['Tag']['name'] ?? $source['name'] ?? '');
    },
];

$namespaces = [];
$custom = [];
foreach ((array)$data['tags'] as $namespace => $entries) {
    if ($namespace === 'Custom Tags' || empty($entries[0]['Taxonomy'])) {
        $custom = array_merge($custom, $entries);
        continue;
    }
    usort($entries, $byCount);
    $namespaces[$namespace] = $entries;
}
uasort($namespaces, function ($a, $b) use ($countOf) {
    return array_sum(array_map($countOf, $b)) <=> array_sum(array_map($countOf, $a));
});
usort($custom, $byCount);
?>
<div class="ps-groups<?= count($namespaces) > $groupFold ? ' is-folded-groups' : '' ?>">
    <?php $g = 0; foreach ($namespaces as $namespace => $entries): ?>
        <?php $taxonomy = $entries[0]['Taxonomy']; ?>
        <section class="ps-group<?= count($entries) > $fold ? ' is-folded' : '' ?><?= $g++ >= $groupFold ? ' ps-fold-group' : '' ?>">
            <header class="ps-group-head">
                <a class="ps-group-name ps-mono" href="<?= h($baseurl . '/taxonomies/view/' . (int)$taxonomy['id']) ?>"><?= h($namespace) ?></a>
                <span class="ps-group-aside"><?= h(__n('%s tag', '%s tags', count($entries), count($entries))) ?></span>
            </header>
            <?php if (!empty($taxonomy['description'])): ?>
                <p class="ps-group-desc"><?= h($taxonomy['description']) ?></p>
            <?php endif; ?>
            <ul class="ps-entries">
                <?php foreach ($entries as $i => $entry): ?>
                    <?php
                    $meaning = $entry['TaxonomyEntry']['expanded'] ?? ($entry['TaxonomyPredicate']['expanded'] ?? '');
                    $detail = $entry['TaxonomyEntry']['description'] ?? ($entry['TaxonomyPredicate']['description'] ?? '');
                    $count = $countOf($entry);
                    ?>
                    <li class="ps-entry<?= $i >= $fold ? ' ps-fold' : '' ?>">
                        <div class="ps-entry-line">
                            <?= $this->TagChip->chip(['Tag' => $entry['Tag']], $chipOptions) ?>
                            <a class="ps-entry-n" href="<?= h($tagHref($entry['Tag']['name'])) ?>"
                               title="<?= h(__n('%s event carries it', '%s events carry it', $count, number_format($count))) ?>"><?= h(number_format($count)) ?></a>
                        </div>
                        <?php if ($meaning !== '' && $meaning !== null): ?>
                            <div class="ps-entry-meaning"<?= $detail ? ' title="' . h($detail) . '"' : '' ?>><?= h($meaning) ?></div>
                        <?php endif; ?>
                    </li>
                <?php endforeach; ?>
            </ul>
            <?php if (count($entries) > $fold): ?>
                <button type="button" class="btn btn-link btn-sm ps-unfold" onclick="this.closest('.ps-group').classList.remove('is-folded'); this.remove();">
                    <?= h(__n('Show %s more tag', 'Show %s more tags', count($entries) - $fold, count($entries) - $fold)) ?>
                    <i class="fas fa-chevron-down" aria-hidden="true"></i>
                </button>
            <?php endif; ?>
        </section>
    <?php endforeach; ?>
    <?php if (count($namespaces) > $groupFold): ?>
        <button type="button" class="btn btn-link btn-sm ps-unfold ps-unfold-groups" onclick="this.closest('.ps-groups').classList.remove('is-folded-groups'); this.remove();">
            <?= h(__n('Show %s more taxonomy', 'Show %s more taxonomies', count($namespaces) - $groupFold, count($namespaces) - $groupFold)) ?>
            <i class="fas fa-chevron-down" aria-hidden="true"></i>
        </button>
    <?php endif; ?>
    <?php if ($custom): ?>
        <section class="ps-group">
            <header class="ps-group-head">
                <span class="ps-group-name"><?= __('Outside any taxonomy') ?></span>
                <span class="ps-group-aside"><?= h(__n('%s tag', '%s tags', count($custom), count($custom))) ?></span>
            </header>
            <?= $this->TagChip->collection(array_map(function ($entry) {
                return ['Tag' => $entry['Tag']];
            }, $custom), $chipOptions + ['limit' => 24]) ?>
        </section>
    <?php endif; ?>
</div>
