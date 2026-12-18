<?php
/*
 * The column browser's stylesheet and script as a JSON object
 * ({css: {path, url}, js: {path, url}, extraCss: [{path, url}]}) for
 * loadIndexFilterBrowser() (mispOvermind.js), at the URLs the asset loader
 * would give them.
 *
 * Optional: $extraCss, more stylesheets the host's browser draws with.
 */
$cachedTimestamp = Configure::read('Asset.timestamp') === 'cached';
$asset = function ($name, $ext) use ($cachedTimestamp, $queryVersion) {
    $url = $this->Html->assetUrl($name, [
        'pathPrefix' => Configure::read($ext === 'js' ? 'App.jsBaseUrl' : 'App.cssBaseUrl'),
        'ext' => '.' . $ext,
    ]);
    $version = $cachedTimestamp && file_exists(WWW_ROOT . $url) ? filemtime(WWW_ROOT . $url) : null;
    return ['path' => $url, 'url' => $url . '?v=' . ($version ?: $queryVersion)];
};
echo json_encode([
    'css' => $asset('index-filter-browser', 'css'),
    'js' => $asset('index-filter-browser', 'js'),
    'extraCss' => array_map(function ($name) use ($asset) {
        return $asset($name, 'css');
    }, $extraCss ?? []),
], JSON_HEX_TAG | JSON_HEX_AMP | JSON_UNESCAPED_SLASHES);
