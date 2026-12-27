<?php
/**
 * With S3 enabled, logos are kept in the bucket too, and a server that misses
 * them (rebuilt container, other node) gets them back from there.
 */

use PHPUnit\Framework\TestCase;

if (!defined('APP')) {
    define('APP', dirname(__DIR__) . '/');
}
if (!defined('DS')) {
    define('DS', DIRECTORY_SEPARATOR);
}

if (!class_exists('App', false)) {
    class App
    {
        public static function uses($class, $package = null)
        {
        }
    }
}

if (!class_exists('Configure', false)) {
    class Configure
    {
        public static $values = [];

        public static function read($key = null)
        {
            return self::$values[$key] ?? null;
        }

        public static function write($key, $value)
        {
            self::$values[$key] = $value;
        }
    }
}

require_once __DIR__ . '/../Lib/Tools/FileAccessTool.php';
require_once __DIR__ . '/../Lib/Tools/AttachmentTool.php';

class AttachmentToolImageS3Test extends TestCase
{
    private $path;

    private $s3;

    protected function setUp(): void
    {
        if (!method_exists('Configure', 'write')) {
            $this->markTestSkipped('Configure is stubbed by another test.');
        }
        Configure::write('MISP.attachments_dir', 's3://');
        $this->path = AttachmentTool::IMAGE_DIR . DS . 'orgs' . DS . 'test-' . uniqid() . '.png';
        $this->s3 = new class {
            public $objects = [];
            public $modified = 0;
            public $lists = 0;
            public $downloads = 0;

            public function upload($key, $data)
            {
                $this->objects[$key] = $data;
            }

            public function delete($key)
            {
                unset($this->objects[$key]);
            }

            public function download($key)
            {
                $this->downloads++;
                return $this->objects[$key];
            }

            public function listDirectory($prefix)
            {
                $this->lists++;
                $keys = array_filter(array_keys($this->objects), function ($key) use ($prefix) {
                    return str_starts_with($key, $prefix);
                });
                return array_fill_keys($keys, $this->modified);
            }
        };
        $this->expireSync();
    }

    protected function tearDown(): void
    {
        if ($this->path === null) {
            return;
        }
        Configure::write('MISP.attachments_dir', null);
        @unlink($this->path);
        $this->expireSync();
    }

    private function expireSync()
    {
        @unlink(AttachmentTool::IMAGE_SYNC_FILE);
        clearstatcache();
    }

    private function tool()
    {
        $tool = new AttachmentTool();
        $property = new ReflectionProperty(AttachmentTool::class, 's3client');
        $property->setAccessible(true);
        $property->setValue($tool, $this->s3);
        return $tool;
    }

    public function testUploadedLogoIsRestoredOnServerWithoutIt()
    {
        $this->tool()->saveImageToS3($this->path, 'logo');
        $this->assertSame(['img/orgs/' . basename($this->path) => 'logo'], $this->s3->objects);
        $this->assertFileNotExists($this->path);

        $this->tool()->syncImagesFromS3();
        $this->assertStringEqualsFile($this->path, 'logo');
    }

    public function testLogoFromTheCodeCheckoutIsReplaced()
    {
        file_put_contents($this->path, 'bundled');
        $this->s3->upload('img/orgs/' . basename($this->path), 'customised');
        $this->s3->modified = time() - 3600; // the checkout is newer than the upload

        $this->tool()->syncImagesFromS3();
        $this->assertStringEqualsFile($this->path, 'customised');
    }

    public function testOnlyAChangedLogoIsDownloadedAgain()
    {
        $this->s3->upload('img/orgs/' . basename($this->path), 'first');
        $this->s3->modified = time() - 3600;
        $this->tool()->syncImagesFromS3();
        $this->expireSync();
        $this->tool()->syncImagesFromS3();
        $this->assertSame(1, $this->s3->downloads);

        // Changed in the bucket before the first download was finished
        $this->expireSync();
        $this->s3->upload('img/orgs/' . basename($this->path), 'second');
        $this->s3->modified++;
        $this->tool()->syncImagesFromS3();
        $this->assertStringEqualsFile($this->path, 'second');
    }

    public function testBucketIsNotListedOnEveryRequest()
    {
        $this->tool()->syncImagesFromS3();
        $this->tool()->syncImagesFromS3();
        $this->assertSame(2, $this->s3->lists); // orgs and custom, once each
    }

    public function testKeyCannotLeaveTheImageDirectory()
    {
        $this->s3->upload('img/orgs/../../' . basename($this->path), 'x');
        $this->s3->upload('img/orgs/' . basename($this->path) . '.php', 'x');
        $this->tool()->syncImagesFromS3();
        $this->assertFileNotExists($this->path);
        $this->assertFileNotExists(dirname($this->path, 3) . DS . basename($this->path));
        $this->assertFileNotExists($this->path . '.php');
    }

    public function testDeletedLogoIsNotRestored()
    {
        $tool = $this->tool();
        $tool->saveImageToS3($this->path, 'logo');
        $tool->deleteImageFromS3($this->path);
        $tool->syncImagesFromS3();
        $this->assertFileNotExists($this->path);
    }

    public function testNothingIsSentWithoutS3()
    {
        Configure::write('MISP.attachments_dir', null);
        $this->tool()->saveImageToS3($this->path, 'logo');
        $this->tool()->syncImagesFromS3();
        $this->assertSame([], $this->s3->objects);
        $this->assertSame(0, $this->s3->lists);
    }
}
