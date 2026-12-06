<?php
/**
 * Overmind theme layout.
 */

// Load the Overmind page registry in order to decide which asset stack to emit.
App::uses('OvermindPages', 'Tools');
App::uses('MispLanguage', 'Tools');
App::uses('MispTheme', 'Lib/MispTheme');

// Set by AppController; resolved here too for pages rendered without it,
// such as error pages.
$bootstrapTheme = $bootstrapTheme ?? MispTheme::bootstrapTheme($me ?? null);
// A theme with both palettes starts light and the boot script below may
// switch it; a single-mode theme is that mode, with no dark-mode toggle.
$hasDarkToggle = $bootstrapTheme['mode'] === 'both';
$initialMode = $hasDarkToggle ? 'light' : $bootstrapTheme['mode'];

$currentController = $this->params['controller'];
$currentAction = $this->params['action'];

// Set by the errorPage element, whatever page the error was raised on. Its
// backdrop covers everything under the navbar, which it keeps for a user.
$isErrorPage = !empty($isErrorPage);

$useBootstrap5 = $isErrorPage || OvermindPages::isMigrated($currentController, $currentAction);


// Overmind pages which own the whole viewport (no navbar, no footer, no header strip)
$isAuthPage  = $useBootstrap5 && (
    OvermindPages::isAuthPage($currentController, $currentAction)
    || ($isErrorPage && empty($errorPageNavbar))
);

$useRail = $useBootstrap5 && $bootstrapTheme['navbar'] === 'rail';


$isLegacyFullViewportPage = !$useBootstrap5
    && OvermindPages::normalise($currentController) === 'workflows'
    && OvermindPages::normalise($currentAction) === 'editor';

// Offset behavior for the legacy navbar 
$mainStyle = '';
if (!$useBootstrap5) {
    $debugBarShown = !empty($debugMode) && $debugMode !== 'debugOff';
    $navbarOffset = ($debugBarShown || $isLegacyFullViewportPage) ? 0 : 50;
    $mainStyle = ' style="padding-top:' . $navbarOffset . 'px;"';
}

$configLanguage = (string)Configure::read('Config.language');
$htmlLang = MispLanguage::htmlLang($configLanguage);
$htmlDirection = MispLanguage::direction($configLanguage);


// Auto-logout feature : new event-driven check if MISP.disable_auto_logout is false
$autoLogoutEnabled = $useBootstrap5
    && !$isAuthPage
    && !empty($me)
    && !Configure::read('MISP.disable_auto_logout');

if (substr($currentAction, 0, 6) === 'admin_') {
    $here = $baseurl . '/admin/' . $currentController . '/'
        . substr($currentAction, 6);
} else {
    $here = $baseurl . '/' . $currentController . '/' . $currentAction;
}


?>



<!DOCTYPE html>
<html lang="<?= h($htmlLang) ?>" dir="<?= h($htmlDirection) ?>"<?= $useRail && !$isAuthPage ? ' class="misp-railed"' : '' ?> data-misp-mode="<?= h($initialMode) ?>" data-misp-theme="<?= h($bootstrapTheme['name']) ?>">
<head>
    <meta charset="utf-8">
    <meta http-equiv="X-UA-Compatible" content="IE=edge">
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <meta name="misp-tag-palettes" content="<?= h(implode(' ', $this->TagChip->semanticNamespaces())) ?>">
    <meta name="misp-report-images" content="<?= Configure::read('MISP.enableEventReportImageParsingRule') === true ? '1' : '0' ?>">
    <link rel="shortcut icon" href="<?= $baseurl ?>/img/faviconOvermind.png">
    <title><?= h($title_for_layout) .  ' - ' . h(Configure::read('MISP.title_text') ?: 'MISP') ?></title>
    <?php
        if ($useBootstrap5) {
            // Order matters: more specific stylesheets must come after more generic ones, so that they can override them.
            $css = [
                [$bootstrapTheme['css'], ['preload' => true]],
                ['tom-select.bootstrap5.min', ['preload' => true]],
                ['mainOvermind', ['preload' => true]],
                ['index-table', ['preload' => true]],
                ['attribute-elements', ['preload' => true]],
                // An event's id and icon in any index, and the peek it opens (Events/peek_link).
                ['event-peek', ['preload' => true]],
                // An organisation in any index or modal (Badges/organisation).
                ['org-tile', ['preload' => true]],
                // The rail's styles come with the theme.
                $useRail ? null : ['overmind-navbar', ['preload' => true]],
                ['fontawesome7.min', ['preload' => true]],
                ['print', ['media' => 'print']],
                ['misp-iconify', ['preload' => true]],
                ['onboarding', ['preload' => true]],
                /*
                 * Site-wide, and deliberately not on the Value
                 * Profile's own asset list: the hover card exists to
                 * appear where the reader already is, and `/values/*`
                 * is the one page they do not need it on.
                 */
                ['value-palette', ['preload' => true]],
                ['value-hover-card', ['preload' => true]],
                ['tag-chips', ['preload' => true]],
                // A record's description on its General card (Cards/description).
                ['description-text', ['preload' => true]],
                // Analyst data threads also arrive in modals, which bring no assets.
                ['analyst-rail', ['preload' => true]],
                // So do enrichment results going to an extension.
                ['enrichment-extension-import', ['preload' => true]],
                empty($sidePanels) ? null : ['side-panel', ['preload' => true]],
                empty($sidePanels['news']) ? null : ['news-panel', ['preload' => true]],
                empty($sidePanels['bookmarks']) ? null : ['bookmarks-panel', ['preload' => true]],
            ];
            $css = array_values(array_filter($css));
            $js = [
                ['tom-select.complete.min', ['preload' => true]],
                ['tag-chips', ['preload' => true]],
                ['value-address', ['preload' => true]],
                ['enrichment-extension-import', ['preload' => true]],
            ];
        } else {
            $css = [
                ['bootstrap', ['preload' => true]],
                ['bootstrap-datepicker', ['preload' => true]],
                ['bootstrap-colorpicker', ['preload' => true]],
                ['font-awesome', ['preload' => true]],
                ['chosen.min', ['preload' => true]],
                ['main', ['preload' => true]],
                ['tag-chips', ['preload' => true]],
                ['print', ['media' => 'print']],
            ];
            $js = [
                ['jquery', ['preload' => true]],
                ['chosen.jquery.min', ['preload' => true]],
                ['tag-chips', ['preload' => true]],
            ];
        }
        if (Configure::read('MISP.custom_css')) {
            $css[] = preg_replace('/\.css$/i', '', Configure::read('MISP.custom_css'));
        }
        if (!empty($additionalCss)) {
            $css = array_merge($css, $additionalCss);
        }
        if (!empty($additionalJs)) {
            $js = array_merge($js, $additionalJs);
        }
        echo $this->element('genericElements/assetLoader', [
            'css' => $css,
            'js' => $js,
        ]);
    ?>
    <?php if ($isLegacyFullViewportPage): ?>
        <style>
            /* Give the workflow editor full viewport height */
            body[data-controller="workflows"][data-action="editor"] {
                overflow: hidden;
            }
            body[data-controller="workflows"][data-action="editor"] .root-container {
                height: 100vh;
                margin-top: 0;
            }
        </style>
    <?php endif; ?>
    <?php if (!$useBootstrap5): ?>
    <script>(function(){if(localStorage.getItem('darkMode')==='true'){document.documentElement.setAttribute('data-bs-theme','dark');}})()</script>
    <?php elseif ($hasDarkToggle): ?>
    <script>(function(){if(localStorage.getItem('darkMode')==='true'){var r=document.documentElement;r.setAttribute('data-bs-theme','dark');r.setAttribute('data-misp-mode','dark');}})()</script>
    <?php endif; ?>
</head>
<body class="bg-light" data-controller="<?= h($currentController) ?>" data-action="<?= h($currentAction) ?>">
    <div class="main-wrapper">
        <!-- Navbar -->
        <header>
            <?php
                if (!$useBootstrap5) {
                    if (!$isLegacyFullViewportPage) {
                        echo $this->element('global_menu');
                    }
                } elseif (!$isAuthPage) {
                    $context = [
                        'me' => $me ?? null,
                        'baseurl' => $baseurl,
                        'isAdmin' => $isAdmin ?? false,
                        'isSiteAdmin' => $isSiteAdmin ?? false,
                        'isAclSync' => $isAclSync ?? false,
                        'isAclRegexp' => $isAclRegexp ?? false,
                        'isAclAudit' => $isAclAudit ?? false,
                        'hostOrgUser' => $hostOrgUser ?? false,
                        'bookmarks' => $bookmarks ?? [],
                        'themes' => $themes ?? [],
                        'theme' => $theme ?? null,
                        'themesEnabled' => $themesEnabled ?? false,
                        'intelGraph' => $intelGraph ?? null,
                        'sidePanels' => $sidePanels ?? null,
                        'darkModeToggle' => $hasDarkToggle,
                        'bootstrapTheme' => $bootstrapTheme['name'],
                        'bootstrapThemeChosen' => !empty($bootstrapTheme['userChoice']),
                    ];
                    echo $this->element($useRail ? 'navbar_rail' : 'navbar', [
                        'menus' => $this->Navbar->build($context),
                        'baseurl' => $baseurl,
                        'me' => $me ?? null,
                        'builtinPalette' => $bootstrapTheme['navbar'] === 'builtin',
                    ]);
                }
            ?>
        </header>
        <?php if ($useBootstrap5 && !$isAuthPage && !$isErrorPage && Configure::read('debug') > 0): ?>
            <!-- Debug strip, filled by initDebugStrip() in mispOvermind.js -->
            <div class="accordion mb-0" id="debugAccordionWrapper">
                <div class="accordion-item border-0">
                    <h2 class="accordion-header" id="debugHeading">
                        <button class="accordion-button collapsed bg-warning text-dark py-2"
                                style="border-radius: 0 !important; box-shadow: none !important;"
                                type="button"
                                data-bs-toggle="collapse"
                                data-bs-target="#debugCollapse"
                                aria-expanded="false"
                                aria-controls="debugCollapse">
                            <div class="d-flex justify-content-between align-items-center w-100 me-2">
                                <span>
                                    <i class="fas fa-bug me-2"></i>
                                    <?= __('Debug Mode Enabled') ?>
                                </span>
                                <span class="d-flex gap-2 ms-3">
                                    <span id="debugSqlBadge" class="badge bg-dark d-none"></span>
                                    <span id="debugInfoBadge" class="badge bg-info text-dark d-none"></span>
                                    <span id="debugErrorBadge" class="badge bg-success">
                                        <?= __('0 errors') ?>
                                    </span>
                                </span>
                            </div>
                        </button>
                    </h2>
                    <div id="debugCollapse"
                        class="accordion-collapse collapse"
                        aria-labelledby="debugHeading"
                        data-bs-parent="#debugAccordionWrapper">
                        <div id="debugAccordionContent"
                            class="accordion-body bg-dark text-light small p-0 overflow-auto"
                            style="max-height:500px;">
                            <div class="d-flex justify-content-end px-3 pt-2">
                                <button type="button" id="debugClear"
                                        class="btn btn-sm btn-outline-secondary py-0">
                                    <i class="fas fa-eraser me-1"></i><?= __('Clear') ?>
                                </button>
                            </div>
                            <div id="debugEntries" class="px-3 py-2">
                                <div id="debugEmpty" class="fst-italic opacity-75">
                                    <?= __('No debug output so far.') ?>
                                </div>
                            </div>
                            <div id="debugSqlLog" class="px-3 pb-3 d-none"></div>
                        </div>
                    </div>
                </div>
            </div>
        <?php endif; ?>
        <!-- Flash & Content -->
        <main role="main" class="content"<?= $mainStyle ?>>
            <div id="flashOverlay">
                <div id="flashContainer" class="ov-toast-stack">
                    <?= $this->Flash->render(); ?>
                </div>
            </div>
            <div>
                <?php
                /*
                 * `hideHeaderSection` function is intended for pages where it is not necessary to print a title page
                 */
                if ($useBootstrap5 && !$isAuthPage && empty($hideHeaderSection)) {
                    echo $this->element('headerSection', [
                        'currentController' => $currentController,
                        'currentAction' => $currentAction,
                        'headerActions' => $headerActions ?? [],
                        'headerTitle' => $headerTitle ?? null,
                        'headerDescription' => $headerDescription ?? null,
                        'headerDescriptionHtml' => $headerDescriptionHtml ?? null,
                        'headerIdentity' => $headerIdentity ?? null,
                        'headerTimestamps' => $headerTimestamps ?? null,
                        'headerStats' => $headerStats ?? [],
                        'headerCount' => $headerCount ?? null,
                    ]);
                }
                ?>
                <?= $this->fetch('content') ?>
            </div>
        </main>
    </div>

    <!-- Footer -->
    <?php
        if (!$useBootstrap5) {
            if (!$isLegacyFullViewportPage) {
                echo $this->element('footer');
            }
        } elseif (!$isAuthPage && !$isErrorPage) {
            echo $this->element('footerBS5');
        }
    ?>

    <!-- Cake's query log, rendered only when debug is on -->
    <?= $this->element('sql_dump') ?>

    <!-- Modals, toasts, popovers and the loading overlay -->
    <?= $this->element('chrome_containers', ['legacy' => !$useBootstrap5]) ?>

    <!-- Additional JS for MISP -->
    <?php
        if ($useBootstrap5) {
            // Bootstrap 5 JS
            $bs5Js = [
                'bootstrap.bundle.min',
                'mispOvermind',
                // After `mispOvermind`, which is where `baseurl` is set.
                'value-hover-card',
                'analyst-rail',
                'description-text',
            ];
            if (!$isAuthPage) {
                $bs5Js[] = $useRail ? 'overmind-rail' : 'overmind-navbar';
                $bs5Js[] = 'onboarding';
                $bs5Js[] = 'overmind-invaders';
                $bs5Js[] = 'overmind-ambient';
            }
            echo $this->element('genericElements/assetLoader', [
                'js' => $bs5Js,
            ]);
            if (!$isAuthPage && !empty($intelGraph)) {
                echo $this->element('intel_graph_boot');
            }
            if (!$isAuthPage && !empty($sidePanels)) {
                echo $this->element('side_panels', ['panels' => $sidePanels]);
            }
        } else {
            // Bootstrap 2 JS
            echo $this->element('genericElements/assetLoader', [
                'js' => [
                    'misp-touch',
                    'bootstrap',
                    'bootstrap-timepicker',
                    'bootstrap-datepicker',
                    'bootstrap-colorpicker',
                    'misp',
                    'keyboard-shortcuts-definition',
                    'keyboard-shortcuts',
                ],
            ]);
        }
    ?>

    <script>
        var baseurl = <?= json_encode($baseurl, JSON_UNESCAPED_SLASHES) ?>;
        // CSRF token for hand-built same-origin AJAX, which has no rendered form
        // to carry _Token fields. Sent as the X-CSRF-Token header - see
        // BetterSecurityComponent::_validateCsrf().
        var csrfToken = <?= json_encode(isset($this->request->params['_Token']['key']) ? $this->request->params['_Token']['key'] : '') ?>;
        var here = <?= json_encode($here, JSON_UNESCAPED_SLASHES) ?>;

<?php if ($autoLogoutEnabled): ?>
        window.mispAutoLogout = true;
<?php endif; ?>
<?php if ($useBootstrap5 && !$isAuthPage && !$isErrorPage && !empty($onboardingAutostart)): ?>
        <?php // Set by AppController::beforeRender when the user has never been
              // shown the tour. onboarding.js reads it on DOMContentLoaded,
              // which has not fired yet at this point in the document, and
              // clears the marker server-side once the tour is up. ?>
        window.mispOnboardingAutostart = true;
<?php endif; ?>

    </script>
</body>
</html>
