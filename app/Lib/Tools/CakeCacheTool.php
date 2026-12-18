<?php
App::uses('ConnectionManager', 'Model');
App::uses('FileAccessTool', 'Tools');
App::uses('GitTool', 'Tools');

/**
 * CakePHP's own caches. Under APCu the web server's copy is out of reach of
 * the command line, so the web server clears it itself when the code changes.
 */
class CakeCacheTool
{
    const FINGERPRINT_KEY = '__misp_code_fingerprint';

    /**
     * The fingerprint lives in the class map itself: a request that loaded the
     * old map and writes it back on exit brings the old one back with it.
     *
     * @return bool Whether the caches were cleared.
     */
    public static function clearIfCodeChanged()
    {
        if (CakeCacheToolAppMap::fingerprint() === self::codeFingerprint()) {
            return false;
        }
        self::clear();
        return true;
    }

    /**
     * @return void
     */
    public static function clear()
    {
        Cache::clear();
        Cache::clear(false, '_cake_core_');
        Cache::clear(false, '_cake_model_');
        clearCache();

        // The file engine's leftovers, for when the web server uses APCu.
        $files = array_merge(
            glob(CACHE . 'models' . DS . 'myapp*') ?: [],
            glob(CACHE . 'persistent' . DS . 'myapp*') ?: []
        );
        foreach ($files as $file) {
            if (is_file($file)) {
                @unlink($file);
            }
        }

        // Else this process writes back what it holds on exit.
        foreach (ConnectionManager::sourceList() as $name) {
            $dataSource = ConnectionManager::getDataSource($name);
            if ($dataSource instanceof DboSource) {
                $dataSource->flushMethodCache();
            }
        }
        CakeCacheToolAppMap::reset(self::codeFingerprint());
    }

    /**
     * @return string
     */
    public static function codeFingerprint()
    {
        $version = @file_get_contents(ROOT . DS . 'VERSION.json');
        try {
            $commit = GitTool::currentCommit(ROOT);
        } catch (Exception $e) {
            // No checkout, or the ref only in packed-refs.
            $commit = '';
        }
        return sha1(($version === false ? '' : $version) . "\n" . $commit);
    }
}

/**
 * App's in-memory maps are protected: only a subclass reaches them.
 */
class CakeCacheToolAppMap extends App
{
    /**
     * @return string|null
     */
    public static function fingerprint()
    {
        $key = CakeCacheTool::FINGERPRINT_KEY;
        return isset(static::$_map[$key]) ? static::$_map[$key] : null;
    }

    /**
     * @param string $fingerprint
     * @return void
     */
    public static function reset($fingerprint)
    {
        static::$_map = [CakeCacheTool::FINGERPRINT_KEY => $fingerprint];
        static::$_objects = [];
        static::$_cacheChange = true;
        static::$_objectCacheChange = false;
    }
}
