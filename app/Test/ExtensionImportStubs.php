<?php
/** Framework stubs for ExtensionImportTest; loaded only in its isolated processes. */
require_once __DIR__ . '/ExtensionEnrichmentStubs.php';
require_once __DIR__ . '/../Lib/Tools/ColourPaletteTool.php';

/** Events, answering the nested AND conditions and the order the candidates query uses. */
class ExtensionImportEvents extends ExtensionEnrichmentTable
{
    public function find($type, $options = [])
    {
        $conditions = $options['conditions'] ?? [];
        foreach ($conditions['AND'] ?? [] as $clause) {
            $conditions += $clause;
        }
        unset($conditions['AND']);
        $found = parent::find($type, ['conditions' => $conditions] + $options);
        if ($type === 'all' && !empty($options['order'])) {
            usort($found, function ($a, $b) {
                return [$b['Event']['timestamp'], $b['Event']['id']] <=> [$a['Event']['timestamp'], $a['Event']['id']];
            });
        }
        return $found;
    }
}

class ExtensionImportEventTags extends ExtensionEnrichmentTable
{
    public $Tag;
    /** @var array tag id => true for attaches that fail */
    public $failing = [];

    public function attachTagToEvent($eventId, array $tag, &$nothingToChange = false)
    {
        foreach ($this->rows as $row) {
            if ((int)$row['event_id'] === (int)$eventId && (int)$row['tag_id'] === (int)$tag['id']) {
                $nothingToChange = true;
                return true;
            }
        }
        if (isset($this->failing[$tag['id']])) {
            return false;
        }
        $this->rows[] = ['event_id' => (int)$eventId, 'tag_id' => (int)$tag['id']];
        return true;
    }
}

class ExtensionImportTags
{
    /** @var array lower-case name => id */
    public $ids = [];
    public $captured = [];

    public function captureTag(array $tag, array $user, $force = false)
    {
        $this->captured[] = [$tag['name'], $force];
        $key = mb_strtolower($tag['name']);
        if (!isset($this->ids[$key])) {
            $this->ids[$key] = 900 + count($this->ids);
        }
        return $this->ids[$key];
    }
}

class ExtensionImportTaxonomies
{
    public $enabled = true;
    /** @var array As Taxonomy::getTaxonomy() returns `entries` */
    public $entries = [];
    /** @var ExtensionImportTags|null Tags addTags() creates */
    public $tags;
    public $added = [];

    public function find($type, $options = [])
    {
        $conditions = $options['conditions'];
        if (!$this->enabled || $conditions['Taxonomy.namespace'] !== 'extended-event' || $conditions['Taxonomy.enabled'] !== 1) {
            return [];
        }
        return ['Taxonomy' => ['id' => 7]];
    }

    public function getTaxonomy($id)
    {
        return $id === 7 ? ['entries' => $this->entries] : false;
    }

    public function addTags($id, $tagList = false)
    {
        $this->added[] = [$id, $tagList];
        foreach ($tagList as $name) {
            $this->tags->ids[mb_strtolower($name)] = 800 + count($this->tags->ids);
        }
        return true;
    }
}

class ExtensionImportSharingGroups extends ExtensionEnrichmentSharingGroups
{
    /** @var array id => name */
    public $names = [];

    public function find($type, $options = [])
    {
        if ($type === 'list') {
            return array_intersect_key($this->names, array_flip((array)$options['conditions']['SharingGroup.id']));
        }
        $id = (int)$options['conditions']['SharingGroup.id'];
        return isset($this->names[$id]) ? ['SharingGroup' => ['name' => $this->names[$id]]] : [];
    }
}

class ExtensionImportLog
{
    public $entries = [];

    public function createLogEntry($user, $action, $model, $modelId, $title, $change = null)
    {
        $this->entries[] = [$action, $model, $modelId, $title];
    }
}

class ExtensionImportTestEvent extends ExtensionEnrichmentTestEvent
{
    public $id;
    public $Orgc;
    public $EventTag;
    /** @var array What _add() was given */
    public $addedEvents = [];
    /** @var string|true What _add() answers */
    public $addResult = true;
    public $unpublished = [];
    public $log;

    public function createEventConditions($user, $skip_own_event_rule = false)
    {
        return ['AND' => []];
    }

    public function _add(array &$data, $fromXml, array $user, $org_id = 0, $passAlong = null, $fromPull = false, $jobId = null, &$created_id = 0, &$validationErrors = array(), $fingerprint = false, $feed = null)
    {
        $this->addedEvents[] = ['data' => $data, 'org_id' => $org_id, 'fromXml' => $fromXml];
        if ($this->addResult === true) {
            $this->id = 50;
        }
        return $this->addResult;
    }

    public function unpublishEvent($eventOrEventId, $proposalLock = false, $timestamp = null)
    {
        $this->unpublished[] = is_array($eventOrEventId) ? $eventOrEventId['Event']['id'] : $eventOrEventId;
        return true;
    }

    public function loadLog()
    {
        return $this->log;
    }
}
