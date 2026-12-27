<?php
App::uses('AWSS3Client', 'Tools');
App::uses('ProcessTool', 'Tools');
App::uses('JsonTool', 'Tools');

class AttachmentTool
{
    const ZIP_PASSWORD = 'infected';
    const ADVANCED_EXTRACTION_SCRIPT_PATH = APP . 'files/scripts/generate_file_objects.py';

    // GD allocates 4 bytes per pixel outside memory_limit
    const MAX_IMAGE_PIXELS = 50000000;

    const IMAGE_DIR = APP . 'files/img';
    const IMAGE_SYNC_FILE = APP . 'tmp/s3_image_sync';
    const IMAGE_SYNC_INTERVAL = 300; // seconds

    /** @var AWSS3Client */
    private $s3client;

    /**
     * @param int $eventId
     * @param int $attributeId
     * @param string $path_suffix
     * @return bool
     * @throws Exception
     */
    public function exists($eventId, $attributeId, $path_suffix = '')
    {
        return $this->_exists(false, $eventId, $attributeId, $path_suffix);
    }

    /**
     * @param int $eventId
     * @param int $attributeId
     * @param string $path_suffix
     * @return bool
     * @throws Exception
     */
    public function shadowExists($eventId, $attributeId, $path_suffix = '')
    {
        return $this->_exists(true, $eventId, $attributeId, $path_suffix);
    }

    /**
     * @param bool $shadow
     * @param int $eventId
     * @param int $attributeId
     * @param string $path_suffix
     * @return bool
     * @throws Exception
     */
    protected function _exists($shadow, $eventId, $attributeId, $path_suffix = '')
    {
        if ($this->attachmentDirIsS3()) {
            $s3 = $this->loadS3Client();
            $path = $this->getPath($shadow, $eventId, $attributeId, $path_suffix);
            return $s3->exist($path);
        } else {
            try {
                $this->_getFile($shadow, $eventId, $attributeId, $path_suffix);
            } catch (NotFoundException $e) {
                return false;
            }
        }

        return true;
    }

    /**
     * @param int $eventId
     * @param int $attributeId
     * @param string $path_suffix
     * @return string
     * @throws Exception
     */
    public function getContent($eventId, $attributeId, $path_suffix = '')
    {
        return $this->_getContent(false, $eventId, $attributeId, $path_suffix);
    }

    /**
     * @param int $eventId
     * @param int $attributeId
     * @param string $path_suffix
     * @return string
     * @throws Exception
     */
    public function getShadowContent($eventId, $attributeId, $path_suffix = '')
    {
        return $this->_getContent(true, $eventId, $attributeId, $path_suffix);
    }

    /**
     * @param bool $shadow
     * @param int $eventId
     * @param int $attributeId
     * @param string $path_suffix
     * @return string
     * @throws Exception
     */
    protected function _getContent($shadow, $eventId, $attributeId, $path_suffix = '')
    {
        if ($this->attachmentDirIsS3()) {
            $s3 = $this->loadS3Client();
            $path = $this->getPath($shadow, $eventId, $attributeId, $path_suffix);
            return $s3->download($path);
        } else {
            $file = $this->_getFile($shadow, $eventId, $attributeId, $path_suffix);
            $result = $file->read();
            if ($result === false) {
                throw new Exception("Could not read file '{$file->path}'.");
            }
            return $result;
        }
    }

    /**
     * @param int $eventId
     * @param int $attributeId
     * @param string $pathSuffix
     * @return File
     * @throws Exception
     */
    public function getFile($eventId, $attributeId, $pathSuffix = '')
    {
        return $this->_getFile(false, $eventId, $attributeId, $pathSuffix);
    }

    /**
     * @param int $eventId
     * @param int $attributeId
     * @param string $pathSuffix
     * @return File
     * @throws Exception
     */
    public function getShadowFile($eventId, $attributeId, $pathSuffix = '')
    {
        return $this->_getFile(true, $eventId, $attributeId, $pathSuffix);
    }

    /**
     * @param bool $shadow
     * @param int $eventId
     * @param int $attributeId
     * @param string $pathSuffix
     * @return File
     * @throws Exception
     */
    protected function _getFile($shadow, $eventId, $attributeId, $pathSuffix = '')
    {
        $path = $this->getPath($shadow, $eventId, $attributeId, $pathSuffix);

        if ($this->attachmentDirIsS3()) {
            $s3 = $this->loadS3Client();
            $content = $s3->download($path);

            $file = new File($this->tempFileName());
            if (!$file->write($content)) {
                throw new Exception("Could not write temporary file '{$file->path}'.");
            }

        } else {
            $filepath = $this->attachmentDir() . DS . $path;
            $file = new File($filepath);
            if (!is_file($file->path)) {
                if (Configure::read('MISP.attachments_bucketed')) {
                    // Try non-bucketed path for backward compatibility
                    $nonBucketedPath = $this->getPath($shadow, $eventId, $attributeId, $pathSuffix, true);
                    $filepath_unbucketed = $this->attachmentDir() . DS . $nonBucketedPath;
                    $file = new File($filepath_unbucketed);
                    if (!is_file($file->path)) {
                        throw new NotFoundException("Neither file '$filepath_unbucketed' nor '$filepath' exists.");
                    }
                    return $file;
                }
                throw new NotFoundException("File '$filepath' does not exist.");
            }
        }

        return $file;
    }

    /**
     * @param int $eventId
     * @param int $attributeId
     * @param string $data
     * @param string $pathSuffix
     * @return bool
     * @throws Exception
     */
    public function save($eventId, $attributeId, $data, $pathSuffix = '')
    {
        return $this->_save(false, $eventId, $attributeId, $data, $pathSuffix);
    }

    /**
     * @param int $eventId
     * @param int $attributeId
     * @param string $data
     * @param string $pathSuffix
     * @return bool
     * @throws Exception
     */
    public function saveShadow($eventId, $attributeId, $data, $pathSuffix = '')
    {
        return $this->_save(true, $eventId, $attributeId, $data, $pathSuffix);
    }

    /**
     * @param bool $shadow
     * @param int $eventId
     * @param int $attributeId
     * @param string $data
     * @param string $pathSuffix
     * @return bool
     * @throws Exception
     */
    protected function _save($shadow, $eventId, $attributeId, $data, $pathSuffix = '')
    {
        $path = $this->getPath($shadow, $eventId, $attributeId, $pathSuffix);

        if ($this->attachmentDirIsS3()) {
            $s3 = $this->loadS3Client();
            $s3->upload($path, $data);

        } else {
            $path = $this->attachmentDir() . DS . $path;
            FileAccessTool::writeToFile($path, $data, true);
        }

        return true;
    }

    /**
     * @param int $eventId
     * @param int $originalId
     * @param int $newId
     * @param string $pathSuffix
     * @return bool
     * @throws Exception
     */
    public function changeID($eventId, $originalId, $newId, $pathSuffix = '')
    {
        return $this->_changeID(false, $eventId, $originalId, $newId, $pathSuffix);
    }

    /**
     * @param bool $shadow
     * @param int $eventId
     * @param int $originalId
     * @param int $newId
     * @param string $pathSuffix
     * @return bool
     * @throws Exception
     */
    protected function _changeID($shadow, $eventId, $originalId, $newId, $pathSuffix = '')
    {
        $path = $this->getPath($shadow, $eventId, $originalId, $pathSuffix);
        $newPath = $this->getPath($shadow, $eventId, $newId, $pathSuffix);

        if ($this->attachmentDirIsS3()) {
            $s3 = $this->loadS3Client();
            $s3->rename($path, $newPath);
        } else {
            $path = $this->attachmentDir() . DS . $path;
            FileAccessTool::renameFile($path, $newId);
        }

        return true;
    }

    /**
     * @param int $eventId
     * @param int $attributeId
     * @param string $pathSuffix
     * @return bool
     * @throws Exception
     */
    public function delete($eventId, $attributeId, $pathSuffix = '')
    {
        return $this->_delete(false, $eventId, $attributeId, $pathSuffix);
    }

    /**
     * @param int $eventId
     * @param int $attributeId
     * @param string $pathSuffix
     * @return bool
     * @throws Exception
     */
    public function deleteShadow($eventId, $attributeId, $pathSuffix = '')
    {
        return $this->_delete(true, $eventId, $attributeId, $pathSuffix);
    }

    /**
     * @param bool $shadow
     * @param int $eventId
     * @param int $attributeId
     * @param string $pathSuffix
     * @return bool Return true if file was deleted, `false` if file doesn't exists.
     * @throws Exception
     */
    protected function _delete($shadow, $eventId, $attributeId, $pathSuffix = '')
    {
        if ($this->attachmentDirIsS3()) {
            $s3 = $this->loadS3Client();
            $path = $this->getPath($shadow, $eventId, $attributeId, $pathSuffix);
            $s3->delete($path);
        } else {
            try {
                $file = $this->_getFile($shadow, $eventId, $attributeId, $pathSuffix);
            } catch (NotFoundException $e) {
                return false;
            }

            if (!$file->delete()) {
                throw new Exception(__('Delete of file attachment failed. Please report to administrator.'));
            }
        }

        return true;
    }

    /**
     * Deletes all attributes and shadow attributes files.
     *
     * @param int $eventId
     * @return bool
     * @throws Exception
     */
    public function deleteAll($eventId)
    {
        $this->assertId($eventId);
        if ($this->attachmentDirIsS3()) {
            // AWS S3 SDK validates that the Directory (Prefix) to delete is a string.
            // So we need to validate that it can be casted to string
            if (is_object($eventId) && !method_exists($eventId, '__toString')) {
                throw new \InvalidArgumentException("Object of class " . get_class($eventId) . " cannot be cast to string.");
            }
            // Also validate that we're not trying to cast arrays, resources or closures
            if (is_array($eventId) || is_resource($eventId) || $eventId instanceof \Closure) {
                throw new \InvalidArgumentException("Value of type " . get_debug_type($eventId) . " cannot be cast to string.");
            }
            $prefix = (string) $eventId;
            // Check if casting resulted in an empty string when it shouldn't have. Also check the edge case when $eventId is bool(true)
            if (($prefix === '' && !in_array($eventId, [null, false, 0, 0.0, ''], true)) || ($prefix === '1' && $eventId === true)) {
                throw new \InvalidArgumentException(
                    "Casting to string failed for value of type: " . get_debug_type($eventId) .
                    " with value: " . var_export($eventId, true)
                );
            }
            $s3 = $this->loadS3Client();
            $s3->deleteDirectory($prefix);
        } else {
            App::uses('Folder', 'Utility');
            $dirPath = $this->attachmentDir();

            foreach (array($dirPath, $dirPath . DS . 'shadow') as $dirPath) {
                $folder = new Folder($dirPath . DS . $eventId);
                if ($folder->pwd() && !$folder->delete()) {
                    throw new Exception("Delete of directory '{$folder->pwd()}' failed: " . implode(', ', $folder->errors()));
                }
            }
        }

        return true;
    }

    /**
     * Keep a copy of an organisation or instance logo in S3, the local file is just a cache then.
     *
     * @param string $path Path of the logo in IMAGE_DIR
     * @param string $data
     * @throws Exception
     */
    public function saveImageToS3($path, $data)
    {
        if ($this->attachmentDirIsS3()) {
            $this->loadS3Client()->upload($this->imageKey($path), $data);
        }
    }

    /**
     * @param string $path Path of the logo in IMAGE_DIR
     * @throws Exception
     */
    public function deleteImageFromS3($path)
    {
        if ($this->attachmentDirIsS3()) {
            $this->loadS3Client()->delete($this->imageKey($path));
        }
    }

    /**
     * Download logos that are missing on this server or differ from their version in S3.
     *
     * @throws Exception
     */
    public function syncImagesFromS3()
    {
        if (!$this->attachmentDirIsS3() || (int)@filemtime(self::IMAGE_SYNC_FILE) > time() - self::IMAGE_SYNC_INTERVAL) {
            return;
        }
        // Touch first, so an unreachable S3 does not slow down every request
        touch(self::IMAGE_SYNC_FILE);
        clearstatcache(true, self::IMAGE_SYNC_FILE);

        $s3 = $this->loadS3Client();
        foreach (['orgs', 'custom'] as $type) {
            foreach ($s3->listDirectory('img/' . $type . '/') as $key => $lastModified) {
                $filename = basename($key);
                if ($key !== "img/$type/$filename" || !preg_match('/\.(png|svg)$/', $filename)) {
                    continue;
                }
                $path = self::IMAGE_DIR . DS . $type . DS . $filename;
                // A downloaded logo gets the time of its S3 version, any other time means it is not that version
                if (!file_exists($path) || filemtime($path) !== $lastModified) {
                    FileAccessTool::writeToFile($path, (string)$s3->download($key), true);
                    touch($path, $lastModified);
                }
            }
        }
    }

    /**
     * @param string $path
     * @return string
     */
    private function imageKey($path)
    {
        return 'img/' . basename(dirname($path)) . '/' . basename($path);
    }

    /**
     * It is not possible to use PHP extensions for compressing. The reason is, that extensions support just AES encrypted
     * files, but these files are not supported in Windows and in Python. So the only solution is to use 'zip' command.
     *
     * @param string $originalFilename
     * @param string $content
     * @param string $md5
     * @return string Content of zipped file
     * @throws Exception
     */
    public function encrypt($originalFilename, $content, $md5)
    {
        // The entry names are fixed by the archive format (<md5>, <md5>.filename.txt),
        // so concurrent samples with the same MD5 each need their own directory.
        $workDir = $this->createPrivateTempDir();
        $sampleFile = $workDir . DS . $md5;
        $filenameFile = $sampleFile . '.filename.txt';
        $zipFile = $sampleFile . '.zip';

        $exec = [
            'zip',
            '-j', // junk (don't record) directory names
            '-P', // use standard encryption
            self::ZIP_PASSWORD,
            $zipFile,
            $sampleFile,
            $filenameFile,
        ];

        try {
            FileAccessTool::writeToFile($sampleFile, $content);
            FileAccessTool::writeToFile($filenameFile, $originalFilename);
            ProcessTool::execute($exec);
            return FileAccessTool::readFromFile($zipFile);

        } catch (Exception $e) {
            throw new Exception("Could not create encrypted ZIP file '$zipFile'.", 0, $e);

        } finally {
            FileAccessTool::deleteFileIfExists($sampleFile);
            FileAccessTool::deleteFileIfExists($filenameFile);
            FileAccessTool::deleteFileIfExists($zipFile);
            @rmdir($workDir);
        }
    }

    /**
     * @return string Path of a new directory only this process can use
     * @throws Exception
     */
    private function createPrivateTempDir()
    {
        $tempDir = $this->tempDir();
        for ($i = 0; $i < 5; $i++) {
            $dir = $tempDir . DS . 'MISP_sample_' . bin2hex(random_bytes(16));
            if (@mkdir($dir, 0700)) {
                return $dir;
            }
        }
        throw new Exception("Could not create a temporary directory in `$tempDir`.");
    }

    /**
     * @param string $content
     * @param array $hashTypes
     * @return array
     * @throws InvalidArgumentException
     */
    public function computeHashes($content, array $hashTypes = array())
    {
        $validHashes = array('md5', 'sha1', 'sha256');
        $hashes = [];
        foreach ($hashTypes as $hashType) {
            if (!in_array($hashType, $validHashes)) {
                throw new InvalidArgumentException("Hash type '$hashType' is not valid hash type.");
            }
            $hashes[$hashType] = hash($hashType, $content);
        }
        return $hashes;
    }

    /**
     * @param string $pythonBin
     * @param string $filePath
     * @return array
     * @throws Exception
     */
    public function advancedExtraction($filePath)
    {
        return $this->executeAndParseJsonOutput([
            ProcessTool::pythonBin(),
            self::ADVANCED_EXTRACTION_SCRIPT_PATH,
            '-p',
            $filePath,
        ]);
    }

    /**
     * @param string $pythonBin
     * @return array
     * @throws Exception
     */
    public function checkAdvancedExtractionStatus()
    {
        return $this->executeAndParseJsonOutput([ProcessTool::pythonBin(), self::ADVANCED_EXTRACTION_SCRIPT_PATH, '-c']);
    }

    /**
     * Decodes an image only when its header reports sane dimensions.
     *
     * @param string $data
     * @return resource|GdImage|false
     */
    public static function createImageFromString($data)
    {
        $size = is_string($data) ? @getimagesizefromstring($data) : false;
        if (!$size || $size[0] < 1 || $size[1] < 1 || $size[0] * $size[1] > self::MAX_IMAGE_PIXELS) {
            return false;
        }
        return static::decodeImage($data);
    }

    protected static function decodeImage($data)
    {
        return imagecreatefromstring($data);
    }

    /**
     * @param string $data
     * @param int $maxWidth
     * @param int $maxHeight
     * @param string $outputFormat Can be 'png' or 'webp'
     * @return string
     * @throws Exception
     */
    public function resizeImage($data, $maxWidth, $maxHeight, $outputFormat = 'png')
    {
        $image = static::createImageFromString($data);
        if ($image === false) {
            throw new Exception("Image is not valid.");
        }

        $currentWidth = imagesx($image);
        $currentHeight = imagesy($image);

        // Compute thumbnail size with keeping ratio
        if ($currentWidth > $currentHeight) {
            $newWidth = min($currentWidth, $maxWidth);
            $divisor = $currentWidth / $newWidth;
            $newHeight = floor($currentHeight / $divisor);
        } else {
            $newHeight = min($currentHeight, $maxHeight);
            $divisor = $currentHeight / $newHeight;
            $newWidth = floor($currentWidth / $divisor);
        }

        $imageThumbnail = imagecreatetruecolor($newWidth, $newHeight);

        // Allow transparent background
        imagealphablending($imageThumbnail, false);
        imagesavealpha($imageThumbnail, true);
        $transparent = imagecolorallocatealpha($imageThumbnail, 255, 255, 255, 127);
        imagefilledrectangle($imageThumbnail, 0, 0, $newWidth, $newHeight, $transparent);

        // Resize image
        imagecopyresampled($imageThumbnail, $image, 0, 0, 0, 0, $newWidth, $newHeight, $currentWidth, $currentHeight);
        imagedestroy($image);

        // Output image to string
        ob_start();
        if ($outputFormat === 'webp') {
            if (!function_exists('imagewebp')) {
                throw new InvalidArgumentException("Webp image format is not supported.");
            }
            imagewebp($imageThumbnail);
        } elseif ($outputFormat === 'png') {
            imagepng($imageThumbnail, null, 9);
        } else {
            throw new InvalidArgumentException("Unsupported image format $outputFormat.");
        }
        $imageData = ob_get_clean();
        imagedestroy($imageThumbnail);

        return $imageData;
    }

    private function tempFileName()
    {
        $randomName = RandomTool::random_str(false, 12);
        return $this->tempDir() . DS . $randomName;
    }

    /**
     * @return string
     */
    private function tempDir()
    {
        return Configure::read('MISP.tmpdir') ?: sys_get_temp_dir();
    }

    /**
     * @return string
     */
    private function attachmentDir()
    {
        return Configure::read('MISP.attachments_dir') ?: (APP . 'files');
    }

    /**
     * Naive way to detect if we're working in S3
     * @return bool
     */
    public function attachmentDirIsS3()
    {
        $attachmentsDir = Configure::read('MISP.attachments_dir');
        return $attachmentsDir && str_starts_with($attachmentsDir, "s3");
    }

    /**
     * @return AWSS3Client
     */
    private function loadS3Client()
    {
        if ($this->s3client) {
            return $this->s3client;
        }

        $client = new AWSS3Client();
        $client->initTool();
        $this->s3client = $client;
        return $client;
    }

    /**
     * @param bool $shadow
     * @param int $eventId
     * @param int $attributeId
     * @param string $pathSuffix
     * @return string
     */
    private function getPath($shadow, $eventId, $attributeId, $pathSuffix, $forceNonBucketed = false)
    {
        $this->assertId($eventId);
        $this->assertId($attributeId);
        $path = $shadow ? ('shadow' . DS) : '';
        if (Configure::read('MISP.attachments_bucketed') && empty($forceNonBucketed) && !$this->attachmentDirIsS3()) {
            return $path . 'bucket_' . (1000*(floor($eventId / 1000))) . DS . $eventId . DS . $attributeId . $pathSuffix;
        }
        return $path . $eventId . DS . $attributeId . $pathSuffix;
    }

    /**
     * Ids become path components, so only a plain non-negative integer is accepted.
     * @param mixed $id
     * @throws InvalidArgumentException
     */
    private function assertId($id)
    {
        if (!is_int($id) && !(is_string($id) && ctype_digit($id))) {
            throw new InvalidArgumentException('Invalid event or attribute ID for an attachment path.');
        }
    }

    /**
     * @param array $command
     * @return array
     * @throws Exception
     */
    private function executeAndParseJsonOutput(array $command)
    {
        $output = ProcessTool::execute($command);
        try {
            return JsonTool::decode($output);
        } catch (Exception $e) {
            throw new Exception("Command output is not valid JSON.", 0, $e);
        }
    }
}
