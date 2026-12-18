<?php
/**
 * The body of the Galaxies card: per galaxy the clusters the summary's
 * events carry, with what each is and how many events carry it.
 *
 * @var array $card RailCard::element(), its data:
 *   clusters   restSearch context's clusters, galaxy type => entries
 *   tagCounts  tag name => events carrying it
 *   tagHref    callable(string $name): string, the events carrying a tag
 *   fold       clusters shown before the rest of a galaxy folds
 *   groups     galaxies shown before the rest fold
 */
$data = $card['data'];
$counts = $data['tagCounts'];
$tagHref = $data['tagHref'];
$fold = (int)($data['fold'] ?? 5);
$groupFold = (int)($data['groups'] ?? 6);
$countOf = function (array $entry) use ($counts) {
    return (int)($counts[$entry['GalaxyCluster']['tag_name'] ?? ''] ?? 0);
};
$galaxies = [];
foreach ((array)$data['clusters'] as $type => $entries) {
    usort($entries, function ($a, $b) use ($countOf) {
        $order = $countOf($b) <=> $countOf($a);
        return $order !== 0 ? $order : strcmp($a['GalaxyCluster']['value'], $b['GalaxyCluster']['value']);
    });
    $galaxies[$type] = $entries;
}
uasort($galaxies, function ($a, $b) {
    return count($b) <=> count($a);
});
?>
<div class="ps-groups<?= count($galaxies) > $groupFold ? ' is-folded-groups' : '' ?>">
    <?php $g = 0; foreach ($galaxies as $type => $entries): ?>
        <?php $galaxy = $entries[0]['Galaxy'] ?? []; ?>
        <section class="ps-group<?= count($entries) > $fold ? ' is-folded' : '' ?><?= $g++ >= $groupFold ? ' ps-fold-group' : '' ?>">
            <header class="ps-group-head">
                <?php if (!empty($galaxy['icon'])): ?>
                    <i class="<?= $this->FontAwesome->getClass($galaxy['icon']) ?> ps-group-icon" aria-hidden="true"></i>
                <?php endif; ?>
                <?php if (!empty($galaxy['id'])): ?>
                    <a class="ps-group-name" href="<?= h($baseurl . '/galaxies/view/' . (int)$galaxy['id']) ?>"><?= h($galaxy['name'] ?? $type) ?></a>
                <?php else: ?>
                    <span class="ps-group-name"><?= h($type) ?></span>
                <?php endif; ?>
                <span class="ps-group-aside"><?= h(__n('%s cluster', '%s clusters', count($entries), count($entries))) ?></span>
            </header>
            <?php if (!empty($galaxy['description'])): ?>
                <p class="ps-group-desc"><?= h($galaxy['description']) ?></p>
            <?php endif; ?>
            <ul class="ps-entries">
                <?php foreach ($entries as $i => $entry): ?>
                    <?php
                    $cluster = $entry['GalaxyCluster'];
                    $count = $countOf($entry);
                    $description = trim($this->Markdown->toText((string)($cluster['description'] ?? '')));
                    ?>
                    <li class="ps-entry<?= $i >= $fold ? ' ps-fold' : '' ?>">
                        <div class="ps-entry-line">
                            <a class="ps-entry-name" href="<?= h($baseurl . '/galaxy_clusters/view/' . (int)$cluster['id']) ?>"><?= h($cluster['value']) ?></a>
                            <a class="ps-entry-n" href="<?= h($tagHref($cluster['tag_name'])) ?>"
                               title="<?= h(__n('%s event carries it', '%s events carry it', $count, number_format($count))) ?>"><?= h(number_format($count)) ?></a>
                        </div>
                        <?php if ($description !== ''): ?>
                            <div class="ps-entry-meaning" title="<?= h(mb_substr($description, 0, 600)) ?>"><?= h($description) ?></div>
                        <?php endif; ?>
                    </li>
                <?php endforeach; ?>
            </ul>
            <?php if (count($entries) > $fold): ?>
                <button type="button" class="btn btn-link btn-sm ps-unfold" onclick="this.closest('.ps-group').classList.remove('is-folded'); this.remove();">
                    <?= h(__n('Show %s more cluster', 'Show %s more clusters', count($entries) - $fold, count($entries) - $fold)) ?>
                    <i class="fas fa-chevron-down" aria-hidden="true"></i>
                </button>
            <?php endif; ?>
        </section>
    <?php endforeach; ?>
    <?php if (count($galaxies) > $groupFold): ?>
        <button type="button" class="btn btn-link btn-sm ps-unfold ps-unfold-groups" onclick="this.closest('.ps-groups').classList.remove('is-folded-groups'); this.remove();">
            <?= h(__n('Show %s more galaxy', 'Show %s more galaxies', count($galaxies) - $groupFold, count($galaxies) - $groupFold)) ?>
            <i class="fas fa-chevron-down" aria-hidden="true"></i>
        </button>
    <?php endif; ?>
</div>
