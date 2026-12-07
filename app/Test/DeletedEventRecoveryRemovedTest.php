<?php

use PHPUnit\Framework\TestCase;

/**
 * Parses the sources with the tokenizer instead of loading them, so the
 * check does not depend on the Cake bootstrap.
 */
class DeletedEventRecoveryRemovedTest extends TestCase
{
    private const REMOVED_ACTIONS = ['recoverEvent', 'restoreDeletedEvents'];

    /** Only tracked files when this is a git checkout, so untracked local files are ignored. */
    private function filesUnder($directory, $extension)
    {
        $root = realpath($directory);
        $output = [];
        $status = 1;
        exec('git -C ' . escapeshellarg($root) . ' ls-files -z -- . 2>/dev/null', $output, $status);
        $paths = [];
        if ($status === 0) {
            $paths = array_filter(explode("\0", implode("\n", $output)));
        }
        if (!empty($paths)) {
            $paths = array_map(function ($path) use ($root) {
                return $root . '/' . trim($path);
            }, $paths);
        } else {
            foreach (new RecursiveIteratorIterator(new RecursiveDirectoryIterator($root, FilesystemIterator::SKIP_DOTS)) as $file) {
                $paths[] = $file->getPathname();
            }
        }
        return array_values(array_filter($paths, function ($path) use ($extension) {
            return pathinfo($path, PATHINFO_EXTENSION) === $extension;
        }));
    }

    private function source($relative)
    {
        $path = __DIR__ . '/../' . $relative;
        $this->assertFileExists($path);
        return file_get_contents($path);
    }

    private function methods($relative)
    {
        $tokens = token_get_all($this->source($relative));
        $names = [];
        foreach ($tokens as $i => $token) {
            if (!is_array($token) || $token[0] !== T_FUNCTION) {
                continue;
            }
            for ($j = $i + 1; $j < count($tokens); $j++) {
                if (is_array($tokens[$j]) && $tokens[$j][0] === T_STRING) {
                    $names[] = $tokens[$j][1];
                    break;
                }
                if (!is_array($tokens[$j]) && $tokens[$j] !== '&') {
                    break;
                }
            }
        }
        return $names;
    }

    private function aclActions()
    {
        $tokens = token_get_all($this->source('Controller/Component/ACLComponent.php'));
        $keys = [];
        foreach ($tokens as $i => $token) {
            if (is_array($token) && $token[0] === T_CONSTANT_ENCAPSED_STRING) {
                $keys[] = trim($token[1], '\'"');
            }
        }
        return $keys;
    }

    public function testAclListsNoRecoveryActions()
    {
        $keys = $this->aclActions();
        $this->assertContains('runTaxonomyExclusivityCheck', $keys);
        foreach (self::REMOVED_ACTIONS as $action) {
            $this->assertNotContains($action, $keys);
        }
    }

    public function testEventsControllerHasNoRecoveryActions()
    {
        $methods = $this->methods('Controller/EventsController.php');
        $this->assertContains('runTaxonomyExclusivityCheck', $methods);
        foreach (self::REMOVED_ACTIONS as $action) {
            $this->assertNotContains($action, $methods);
        }
    }

    public function testEventModelAndShellHaveNoRecoveryEntryPoints()
    {
        $this->assertNotContains('recoverEvent', $this->methods('Model/Event.php'));
        $shell = $this->methods('Console/Command/EventShell.php');
        $this->assertContains('testEventNotificationEmail', $shell);
        $this->assertNotContains('recoverEvent', $shell);
    }

    public function testLogModelHasNoRecoveryCode()
    {
        $methods = $this->methods('Model/Log.php');
        $this->assertContains('createLogEntry', $methods);
        foreach ($methods as $method) {
            $this->assertNotRegExp(
                '/^(findDeletedEvents|changeParser|recoverDeleted\w*|__recoverDeleted\w*|__executeRecovery\w*)$/',
                $method
            );
        }
    }

    public function testRecoveryViewsAreGone()
    {
        $this->assertFalse(file_exists(__DIR__ . '/../View/Events/recover_event.ctp'));
        $this->assertFalse(file_exists(__DIR__ . '/../View/Events/restore_deleted_events.ctp'));
    }

    public function testNoTemplateLinksToRecoveryActions()
    {
        foreach ($this->filesUnder(__DIR__ . '/../View', 'ctp') as $path) {
            $content = file_get_contents($path);
            $this->assertFalse(strpos($content, 'restoreDeletedEvents') !== false, $path);
            $this->assertFalse(strpos($content, 'restore_deleted_events') !== false, $path);
            $this->assertFalse(strpos($content, 'events/recoverEvent') !== false, $path);
        }
    }
}
