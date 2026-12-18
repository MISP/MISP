<?php
/** Framework stubs for ObjectReferenceExtendedEventTest; loaded only in its isolated processes. */
if (!class_exists('App', false)) {
    class App
    {
        public static function uses($class, $package) {}
    }
}
if (!class_exists('AppModel', false)) {
    class AppModel {}
}
if (!class_exists('NotFoundException', false)) {
    class NotFoundException extends Exception {}
}
require_once __DIR__ . '/../Model/Event.php';
require_once __DIR__ . '/../Model/ObjectReference.php';

/** A table answering finds whose conditions are plain `Model.field => value` equalities. */
class ExtensionReferenceTable
{
    public $alias;
    public $rows;
    public $saved = [];
    public $id;
    public $validationErrors = [];
    public $Attribute;
    public $Event;
    public $ObjectReference;

    public function __construct($alias, array $rows = [])
    {
        $this->alias = $alias;
        $this->rows = $rows;
    }

    public function find($type, $options = [])
    {
        $conditions = $options['conditions'] ?? [];
        $found = array_values(array_filter($this->rows, function (array $row) use ($conditions) {
            foreach ($conditions as $key => $value) {
                $dot = strpos((string)$key, '.');
                $field = $dot === false ? (string)$key : substr($key, $dot + 1);
                if (!is_string($key) || strpos($field, ' ') !== false || is_array($value)) {
                    return false;
                }
                if ((string)($row[$field] ?? '') !== (string)$value) {
                    return false;
                }
            }
            return true;
        }));
        if ($type === 'first') {
            return empty($found) ? [] : [$this->alias => $found[0]];
        }
        return array_map(function (array $row) {
            return [$this->alias => $row];
        }, $found);
    }

    public function hasAny($conditions = null)
    {
        return !empty($this->find('first', ['conditions' => (array)$conditions]));
    }

    public function massageValue($type, $value)
    {
        return $value;
    }

    public function create($data = [], $filterKey = false) {}

    public function save($data = null, $validate = true, $fieldList = [])
    {
        $this->saved[] = $data[$this->alias] ?? $data;
        $this->id = 1000 + count($this->saved);
        return true;
    }
}

class ExtensionReferenceTestObjectReference extends ObjectReference
{
    public $Object;
    public $saved = [];
    public $validationErrors = [];

    public function __construct() {}

    public function find($type = 'first', $query = [])
    {
        return [];
    }

    public function hasAny($conditions = null)
    {
        return false;
    }

    public function create($data = [], $filterKey = false) {}

    public function save($data = null, $validate = true, $fieldList = [])
    {
        $this->saved[] = $data['ObjectReference'] ?? $data;
        return true;
    }
}

class ExtensionReferenceTestSharingGroup
{
    public function restrictElementToUsableGroup(array $user, array $element)
    {
        return $element;
    }
}

class ExtensionReferenceTestEvent extends Event
{
    public $Object;
    public $Attribute;
    public $SharingGroup;
    public $row;

    public function __construct()
    {
        $this->SharingGroup = new ExtensionReferenceTestSharingGroup();
    }

    public function find($type = 'first', $query = [])
    {
        return $this->row;
    }

    public function unpublishEvent($eventOrEventId, $proposalLock = false, $timestamp = null)
    {
        return true;
    }
}
