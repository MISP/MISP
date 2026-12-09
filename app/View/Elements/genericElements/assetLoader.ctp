<?php
$cachedTimestamp = Configure::read('Asset.timestamp') === 'cached';
if ($cachedTimestamp) {
    $timestamps = Cache::read('asset_timestamp_cache', '_cake_core_');
    $cacheChanged = false;
}

$assetTimestamp = function ($url) use (&$timestamps, &$cacheChanged) {
    if (isset($timestamps[$url])) {
        return $timestamps[$url];
    } else {
        $file = WWW_ROOT . $url;
        if (file_exists($file)) {
            if ($version = filemtime($file)) {
                $timestamps[$url] = $version;
                $cacheChanged = true;
                return $version;
            }
        }
    }
    return null;
};

// A visitor who is not logged in must not read the version off the asset
// URLs: they get an opaque token that still changes with it, so the sign-in
// pages drop a stale script or style like every other page.
$assetVersion = null;
if (!empty($me)) {
    $assetVersion = $queryVersion;
} elseif (isset($queryVersion)) {
    $assetVersion = substr(hash('sha256', Configure::read('Security.salt') . '|' . $queryVersion), 0, 12);
}

$preload = [];

if (!empty($css)) {
    $cssBaseUrl = Configure::read('App.cssBaseUrl');
    foreach ($css as $item) {
        if (is_array($item)) {
            $path = $item[0];
            $options = empty($item[1]) ? [] : $item[1];
        } else {
            $path = $item;
            $options = [];
        }

        $url = $this->Html->assetUrl($path, ['pathPrefix' => $cssBaseUrl, 'ext' => '.css']);
        $version = !empty($me) && $cachedTimestamp ? $assetTimestamp($url) : null;
        if (!$version) {
            $version = $assetVersion;
        }
        if ($version) {
            $url .= '?v=' . $version;
        }

        echo "<link rel=\"stylesheet\" href=\"$url\"";
        if (isset($options['media'])) {
            echo " media=\"{$options['media']}\"";
        }
        echo ">\n";

        if (!empty($options['preload'])) {
            $preload[$url] = 'style';
        }
    }
}

if (!empty($js)) {
    $jsBaseUrl = Configure::read('App.jsBaseUrl');
    foreach ($js as $item) {
        if (is_array($item)) {
            $path = $item[0];
            $options = empty($item[1]) ? [] : $item[1];
        } else {
            $path = $item;
            $options = [];
        }

        $url = $this->Html->assetUrl($path, ['pathPrefix' => $jsBaseUrl, 'ext' => '.js']);
        $version = !empty($me) && $cachedTimestamp ? $assetTimestamp($url) : null;
        if (!$version) {
            $version = $assetVersion;
        }
        if ($version) {
            $url .= '?v=' . $version;
        }
        echo "<script src=\"$url\"></script>\n";

        if (!empty($options['preload'])) {
            $preload[$url] = 'script';
        }
    }
}

if ($cachedTimestamp && $cacheChanged) {
    Cache::write('asset_timestamp_cache', $timestamps, '_cake_core_');
}

if (!empty($preload)) {
    $link = [];
    foreach ($preload as $url => $type) {
        $link[] = "<$url>;rel=preload;as=$type";
    }
    $this->response->header('Link', implode(',', $link));
}
