<?php
/**
 * The body of the Mitigations card: the MITRE courses of action that
 * mitigate the techniques on the summary's events, the most needed first,
 * each with the techniques it answers.
 *
 * @var array $card RailCard::element(), its data:
 *   mitigations  Event::extractRelatedCourseOfActions(), tag name => cluster
 *                with occurrence and techniques
 *   tagCounts    tag name => events carrying it
 *   fold         mitigations shown before the rest fold
 */
$data = $card['data'];
$counts = $data['tagCounts'];
$fold = (int)($data['fold'] ?? 8);
$mitigations = array_values($data['mitigations']);
$top = $mitigations ? max(1, (int)$mitigations[0]['occurrence']) : 1;
$split = function ($value) {
    if (preg_match('/^(.*?) - ((?:M|T)\d{4}(?:\.\d{3})?)$/', (string)$value, $m)) {
        return [$m[1], $m[2]];
    }
    return [(string)$value, ''];
};
?>
<ol class="ps-coa<?= count($mitigations) > $fold ? ' is-folded' : '' ?>">
    <?php foreach ($mitigations as $i => $coa): ?>
        <?php
        [$name, $code] = $split($coa['value']);
        $description = trim($this->Markdown->toText((string)($coa['description'] ?? '')));
        $techniques = array_values($coa['techniques']);
        usort($techniques, function ($a, $b) use ($counts) {
            return ($counts[$b['tag_name']] ?? 0) <=> ($counts[$a['tag_name']] ?? 0);
        });
        ?>
        <li class="ps-coa-item<?= $i >= $fold ? ' ps-fold' : '' ?>">
            <span class="ps-coa-rank" aria-hidden="true"><?= $i + 1 ?></span>
            <div class="ps-coa-main">
                <div class="ps-coa-line">
                    <a class="ps-coa-name" href="<?= h($baseurl . '/galaxy_clusters/view/' . (int)$coa['id']) ?>"><?= h($name) ?></a>
                    <?php if ($code !== ''): ?><span class="ps-coa-code"><?= h($code) ?></span><?php endif; ?>
                    <span class="ps-coa-n" title="<?= h(__n('Answers %s use of a technique on these events', 'Answers %s uses of techniques on these events', (int)$coa['occurrence'], (int)$coa['occurrence'])) ?>">
                        <span class="ps-coa-bar" aria-hidden="true"><i style="width: <?= max(4, round($coa['occurrence'] / $top * 100)) ?>%;"></i></span>
                        <?= h(number_format((int)$coa['occurrence'])) ?>
                    </span>
                </div>
                <?php if ($description !== ''): ?>
                    <p class="ps-coa-desc" title="<?= h(mb_substr($description, 0, 800)) ?>"><?= h($description) ?></p>
                <?php endif; ?>
                <?php if ($techniques): ?>
                    <div class="ps-coa-techs">
                        <span class="ps-coa-techs-label"><?= h(__n('Answers %s technique', 'Answers %s techniques', count($techniques), count($techniques))) ?></span>
                        <?php foreach (array_slice($techniques, 0, 8) as $technique): ?>
                            <?php [$techName, $techCode] = $split($technique['value']); ?>
                            <a class="ps-tech" href="<?= h($baseurl . '/galaxy_clusters/view/' . (int)$technique['id']) ?>"
                               title="<?= h(__n('%s: on %s event', '%s: on %s events', (int)($counts[$technique['tag_name']] ?? 0), $technique['value'], (int)($counts[$technique['tag_name']] ?? 0))) ?>">
                                <?php if ($techCode !== ''): ?><span class="ps-tech-code"><?= h($techCode) ?></span><?php endif; ?>
                                <?= h($techName) ?>
                            </a>
                        <?php endforeach; ?>
                        <?php if (count($techniques) > 8): ?>
                            <span class="ps-more" title="<?= h(implode(', ', array_column(array_slice($techniques, 8), 'value'))) ?>">+<?= count($techniques) - 8 ?></span>
                        <?php endif; ?>
                    </div>
                <?php endif; ?>
            </div>
        </li>
    <?php endforeach; ?>
</ol>
<?php if (count($mitigations) > $fold): ?>
    <button type="button" class="btn btn-link btn-sm ps-unfold" onclick="this.previousElementSibling.classList.remove('is-folded'); this.remove();">
        <?= h(__n('Show %s more course of action', 'Show %s more courses of action', count($mitigations) - $fold, count($mitigations) - $fold)) ?>
        <i class="fas fa-chevron-down" aria-hidden="true"></i>
    </button>
<?php endif; ?>
