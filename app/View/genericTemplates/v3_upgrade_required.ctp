<?php
$cake = 'sudo -u www-data app/Console/cake';
$hostSteps = [
    [
        'title' => __('Back up the database'),
        'commands' => [
            'mysqldump --single-transaction --routines --triggers --databases misp > misp-backup.sql',
        ],
        'note' => __('On PostgreSQL: %s. Replace %s with the name of your MISP database, and check that the backup restores before you go on.', '<code>pg_dump -Fc misp &gt; misp-backup.dump</code>', '<code>misp</code>'),
    ],
    [
        'title' => __('Review what will run'),
        'commands' => [$cake . ' Admin migrationStatus'],
    ],
    [
        'title' => __('Run the upgrade'),
        'commands' => [$cake . ' Admin runUpgrade'],
        'note' => __('It takes MISP offline and stops the background workers, applies every pending update, then brings both back. On a large instance this can take hours: run it in a session that survives a disconnect, such as tmux or screen. If it stops, MISP stays offline; fix the cause it reports and run it again, it carries on from there.'),
    ],
    [
        'title' => __('Restart the web server'),
        'commands' => [
            'sudo systemctl restart apache2',
            'sudo systemctl restart php8.2-fpm',
        ],
        'note' => __('Restart whichever runs PHP for MISP: Apache with mod_php, or PHP-FPM, whose service name carries your PHP version. This clears the PHP caches that still hold the old database layout; until then, pages can fail and some changes are not saved.'),
    ],
];
$dockerSteps = [
    [
        'title' => __('Back up the database'),
        'commands' => [
            'docker compose exec -T db sh -c \'mariadb-dump --single-transaction \\',
            '  --routines --triggers -u"$MYSQL_USER" -p"$MYSQL_PASSWORD" \\',
            '  --databases "$MYSQL_DATABASE"\' > misp-backup.sql',
        ],
        'note' => __('This uses the credentials of the %s container. If your database runs outside Docker, back it up the way you usually do. Check that the backup restores before you go on.', '<code>db</code>'),
    ],
    [
        'title' => __('Get the new image'),
        'commands' => ['docker compose pull'],
        'note' => __('If your %s pins %s, set it to the latest release first.', '<code>.env</code>', '<code>CORE_RUNNING_TAG</code>'),
    ],
    [
        'title' => __('Start MISP on the new image'),
        'commands' => [
            'docker compose up -d',
            'docker compose logs -f misp-core',
        ],
        'note' => __('The MISP container runs the upgrade as it starts, and MISP stays offline until it is done. On a large instance this can take hours; the logs show how far it has got.'),
    ],
];
// No -u: the image runs as its own (on OpenShift arbitrary) UID, which MISP.osuser matches.
$dockerManual = 'docker exec -it <container_name> /var/www/MISP/app/Console/cake Admin runUpgrade';
$guideUrl = 'https://github.com/MISP/MISP/blob/3.0/docs/UPGRADE.md#attribute-values-move-to-a-value-table-misp-30';
$guideLink = '<a href="' . h($guideUrl) . '" target="_blank" rel="noopener">' . __('upgrade guide') . '</a>';
$variants = [
    'host' => [
        'lead' => __('The MISP code on this instance is newer than its database. The upgrade only runs from the command line, and MISP stays unavailable until it is done.'),
        'heading' => __('Upgrade steps'),
        'toggle' => __('Not running MISP in Docker?'),
        'intro' => __('Run these from the MISP installation directory (for example %s), as the user your web server runs as. The %s explains each step and what changes; it is also in %s in that directory.', '<code>/var/www/MISP</code>', $guideLink, '<code>docs/UPGRADE.md</code>'),
        'steps' => $hostSteps,
    ],
    'docker' => [
        'lead' => __('The MISP code in this container is newer than its database. The current MISP Docker image runs this upgrade by itself when the container starts, so this container was started from an older image.'),
        'heading' => __('Get the new MISP image'),
        'toggle' => __('Running MISP in Docker?'),
        'intro' => __('Run these on the Docker host, in the directory that holds your %s. The %s explains what the upgrade changes.', '<code>docker-compose.yml</code>', $guideLink),
        'steps' => $dockerSteps,
        'outro' => [
            'text' => __('Built your own image? Run the upgrade inside the container instead, then restart the containers.'),
            'commands' => [$dockerManual, 'docker compose restart'],
        ],
    ],
];
// `/.dockerenv` is the reliable marker; the cgroup check only works on cgroup v1.
$isDocker = file_exists('/.dockerenv');
if (!$isDocker && is_readable('/proc/1/cgroup')) {
    $isDocker = strpos((string)@file_get_contents('/proc/1/cgroup'), 'docker') !== false;
}
$primary = $variants[$isDocker ? 'docker' : 'host'];
$alternate = $variants[$isDocker ? 'host' : 'docker'];
$renderSteps = function (array $variant) {
    ?>
        <p class="note intro"><?= $variant['intro'] ?></p>
        <ol>
            <?php foreach ($variant['steps'] as $step): ?>
            <li>
                <h3><?= h($step['title']) ?></h3>
                <pre><code><?= h(implode("\n", $step['commands'])) ?></code></pre>
                <?php if (!empty($step['note'])): ?>
                <p class="note"><?= $step['note'] ?></p>
                <?php endif; ?>
            </li>
            <?php endforeach; ?>
        </ol>
        <?php if (!empty($variant['outro'])): ?>
        <div class="outro">
            <p class="note"><?= h($variant['outro']['text']) ?></p>
            <pre><code><?= h(implode("\n", $variant['outro']['commands'])) ?></code></pre>
        </div>
        <?php endif; ?>
    <?php
};
$started = $isSiteAdmin && ($progress['running'] || $progress['stopped'] || !$isLive);
$duration = function ($seconds) {
    if ($seconds < 120) {
        return __('%s s', $seconds);
    }
    if ($seconds < 7200) {
        return __('%s min', floor($seconds / 60));
    }
    return __('%s h %s min', floor($seconds / 3600), floor($seconds % 3600 / 60));
};
?>
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="utf-8">
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <link rel="shortcut icon" href="<?= $baseurl ?>/img/faviconOvermind.png">
    <title><?= h($title_for_layout), ' - ', h(Configure::read('MISP.title_text') ?: 'MISP') ?></title>
    <?php if ($started && ($progress['running'] || !$isLive)): ?>
    <meta http-equiv="refresh" content="15">
    <?php endif; ?>
    <style>
        :root {
            --bg: #f4f6f8;
            --card: #ffffff;
            --text: #1f2933;
            --muted: #52606d;
            --border: #d9e2ec;
            --code-bg: #f0f4f8;
            --warn-bg: #fff4e5;
            --warn-border: #f0a202;
            --warn-text: #7a4b00;
            --info-bg: #e8f4fa;
            --info-text: #0d4d66;
            --accent: #1b8db3;
        }
        @media (prefers-color-scheme: dark) {
            :root {
                --bg: #12171c;
                --card: #1b2229;
                --text: #e4e7eb;
                --muted: #9aa5b1;
                --border: #323f4b;
                --code-bg: #10151a;
                --warn-bg: #2b2112;
                --warn-border: #d68f00;
                --warn-text: #f7c873;
                --info-bg: #132a35;
                --info-text: #a6dcef;
                --accent: #3fb5dc;
            }
        }
        * { box-sizing: border-box; }
        body {
            margin: 0;
            padding: 48px 16px;
            background: var(--bg);
            color: var(--text);
            font: 15px/1.55 -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, "Helvetica Neue", Arial, sans-serif;
        }
        .card {
            max-width: 760px;
            margin: 0 auto;
            padding: 32px 36px;
            background: var(--card);
            border: 1px solid var(--border);
            border-radius: 8px;
        }
        .logo img { height: 44px; width: auto; }
        h1 { margin: 24px 0 8px; font-size: 24px; }
        .lead { margin: 0 0 24px; color: var(--muted); font-size: 16px; }
        .warning, .duration {
            margin: 0 0 28px;
            padding: 14px 18px;
            background: var(--warn-bg);
            border-left: 4px solid var(--warn-border);
            border-radius: 4px;
            color: var(--warn-text);
        }
        .duration {
            margin-bottom: 12px;
            background: var(--info-bg);
            border-left-color: var(--accent);
            color: var(--info-text);
        }
        .warning strong, .duration strong { display: block; margin-bottom: 4px; font-size: 16px; }
        .warning p, .duration p { margin: 0; }
        h2 { margin: 0 0 12px; font-size: 17px; }
        ol { margin: 0; padding: 0; list-style: none; counter-reset: step; }
        li { position: relative; padding: 0 0 18px 40px; counter-increment: step; }
        li::before {
            content: counter(step);
            position: absolute;
            left: 0;
            top: 0;
            width: 26px;
            height: 26px;
            border-radius: 50%;
            background: var(--accent);
            color: #fff;
            font-weight: 600;
            font-size: 13px;
            line-height: 26px;
            text-align: center;
        }
        li h3 { margin: 2px 0 6px; font-size: 15px; }
        pre {
            margin: 0;
            padding: 10px 12px;
            white-space: pre-wrap;
            overflow-wrap: anywhere;
            background: var(--code-bg);
            border: 1px solid var(--border);
            border-radius: 4px;
            font-size: 13px;
        }
        code { font-family: SFMono-Regular, Menlo, Consolas, "Liberation Mono", monospace; }
        p code { padding: 1px 4px; background: var(--code-bg); border-radius: 3px; font-size: 13px; }
        .note { margin: 6px 0 0; color: var(--muted); font-size: 14px; }
        .note.intro { margin: -6px 0 16px; }
        .outro { margin: 0 0 20px; }
        .outro .note { margin: 0 0 6px; }
        details.alternate { margin: 0 0 18px; padding: 12px 16px; border: 1px solid var(--border); border-radius: 6px; }
        details.alternate summary { cursor: pointer; color: var(--accent); font-weight: 600; }
        details.alternate[open] summary { margin-bottom: 16px; }
        a { color: var(--accent); }
        .progress { margin: 0 0 28px; padding: 16px 18px; border: 1px solid var(--border); border-radius: 6px; }
        .progress h2 { margin-bottom: 10px; }
        .progress p { margin: 8px 0 0; }
        .bar { height: 8px; overflow: hidden; background: var(--code-bg); border: 1px solid var(--border); border-radius: 4px; }
        .bar span { display: block; height: 100%; background: var(--accent); }
        .progress pre { margin-top: 8px; }
        .footer { margin: 8px 0 0; padding-top: 16px; border-top: 1px solid var(--border); color: var(--muted); font-size: 14px; }
        @media (max-width: 560px) {
            body { padding: 16px; }
            .card { padding: 22px 18px; }
        }
    </style>
</head>
<body>
    <main class="card">
        <div class="logo">
            <picture>
                <source srcset="<?= $baseurl ?>/img/misp-logo-horizontal-light.png" media="(prefers-color-scheme: dark)">
                <img src="<?= $baseurl ?>/img/misp-logo-horizontal.png" alt="MISP">
            </picture>
        </div>
        <h1><?= h($title_for_layout) ?></h1>
        <?php if (!$isSiteAdmin): ?>
        <p class="lead"><?= h($message) ?></p>
        <p class="footer"><a href="<?= $baseurl ?>/users/logout"><?= __('Log out') ?></a></p>
        <?php else: ?>
        <p class="lead"><?= h($primary['lead']) ?></p>

        <?php if ($started): ?>
        <section class="progress" aria-live="polite">
            <h2><?php
                if ($progress['running']) {
                    echo __('Upgrade in progress');
                } elseif ($progress['stopped']) {
                    echo __('The upgrade stopped');
                } else {
                    echo __('MISP is offline');
                }
            ?></h2>
            <div class="bar"><span style="width: <?= $progress['total'] ? round(100 * $progress['applied'] / $progress['total'], 1) : 0 ?>%"></span></div>
            <p><?= __('%s of %s migrations applied.', $progress['applied'], $progress['total']) ?></p>
            <?php if ($progress['running'] && $progress['next']): ?>
            <p><?= __('Now applying %s: %s', '<code>' . h($progress['next']['id']) . '</code>', h($progress['next']['description'])) ?></p>
            <p class="note"><?= __('This pass started %s ago.', $duration(time() - $progress['since'])) ?></p>
            <?php if ($progress['statement']): ?>
            <p class="note"><?= __('Database: stage %s of %s, %s%% done, running for %s.', $progress['statement']['stage'], $progress['statement']['maxStage'], round($progress['statement']['percent'], 1), $duration($progress['statement']['seconds'])) ?></p>
            <?php endif; ?>
            <?php elseif ($progress['stopped']): ?>
            <p><?= __('It stopped at %s (%s). Fix the cause, then run %s again: it carries on from there.', '<code>' . h($progress['next']['id']) . '</code>', h($progress['stopped']['status']), '<code>Admin runUpgrade</code>') ?></p>
            <?php if ($progress['stopped']['error'] !== ''): ?>
            <pre><code><?= h($progress['stopped']['error']) ?></code></pre>
            <?php endif; ?>
            <?php else: ?>
            <p class="note"><?= __('No update is being applied right now. The upgrade may be between two steps.') ?></p>
            <?php endif; ?>
            <?php if ($progress['running'] || !$isLive): ?>
            <p class="note"><?= __('This page refreshes itself every 15 seconds.') ?></p>
            <?php endif; ?>
        </section>
        <?php endif; ?>

        <div class="duration">
            <strong><?= __('The upgrade can take a long time.') ?></strong>
            <p><?= __('Depending on the size of the database, it runs from a few minutes to several hours, and MISP is unavailable the whole time. Plan for the downtime, and let it finish.') ?></p>
        </div>

        <div class="warning" role="alert">
            <strong><?= __('This is a one-way process. Make a database backup first.') ?></strong>
            <p><?= __('Once upgraded, the database can no longer be used by the previous MISP version, and it cannot be downgraded. The only way back is to restore a backup taken before the upgrade.') ?></p>
        </div>

        <h2><?= h($primary['heading']) ?></h2>
        <?php $renderSteps($primary); ?>

        <details class="alternate">
            <summary><?= h($alternate['toggle']) ?></summary>
            <h2><?= h($alternate['heading']) ?></h2>
            <?php $renderSteps($alternate); ?>
        </details>

        <p class="footer"><?= __('This page goes away by itself once the upgrade has finished.') ?> <a href="<?= $baseurl ?>/users/logout"><?= __('Log out') ?></a></p>
        <?php endif; ?>
    </main>
</body>
</html>
