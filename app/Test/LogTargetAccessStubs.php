<?php
/**
 * Loaded only inside the isolated processes of the tests that read logs as an
 * organisation admin. Organisation 7 (ORGA) is the reader's, 8 (ORGB) another;
 * the tables below say what each record belongs to.
 */
if (!class_exists('App', false)) {
    class App
    {
        public static function uses($class, $package = null) {}
        public static function import(...$args) {}
    }
}
if (!class_exists('Configure', false)) {
    class Configure
    {
        public static $values = [];
        public static function read($name = null, $default = null)
        {
            return self::$values[$name] ?? $default;
        }
        public static function write($name, $value)
        {
            self::$values[$name] = $value;
        }
    }
}
if (!class_exists('NotFoundException', false)) {
    class NotFoundException extends RuntimeException {}
}
if (!function_exists('__')) {
    function __($text, ...$args)
    {
        return $args ? vsprintf($text, $args) : $text;
    }
}
if (!class_exists('Model', false)) {
    #[\AllowDynamicProperties]
    class Model
    {
        public $alias;
        public $name;
        public $primaryKey = 'id';
        public $data = [];
        public function __construct($id = false, $table = null, $ds = null) {}
        public function afterFind($results, $primary = false)
        {
            return $results;
        }
    }
}

/**
 * @param string $file
 * @param string $name
 * @return string The method's source, declared public
 */
function logTestMethodSource($file, $name)
{
    $tokens = token_get_all(file_get_contents($file));
    $count = count($tokens);
    for ($i = 0; $i < $count; $i++) {
        if (!is_array($tokens[$i]) || $tokens[$i][0] !== T_FUNCTION) {
            continue;
        }
        $j = $i + 1;
        while (is_array($tokens[$j]) && $tokens[$j][0] === T_WHITESPACE) {
            $j++;
        }
        if (!is_array($tokens[$j]) || $tokens[$j][1] !== $name) {
            continue;
        }
        $source = 'public function';
        $depth = 0;
        for ($k = $i + 1; $k < $count; $k++) {
            $text = is_array($tokens[$k]) ? $tokens[$k][1] : $tokens[$k];
            $source .= $text;
            if ($text === '{') {
                $depth++;
            } elseif ($text === '}' && --$depth === 0) {
                return $source;
            }
        }
    }
    throw new RuntimeException("$name not found in $file");
}

if (!class_exists('AppModel', false)) {
    // The real filter builder, so that a filter reaches the condition the
    // way it does in production.
    $appModel = __DIR__ . '/../Model/AppModel.php';
    eval('class AppModel extends Model {'
        . logTestMethodSource($appModel, 'generic_add_filter')
        . logTestMethodSource($appModel, 'checkParam')
        . ' public function tableRows() { return 1000; }'
        . '}');
}
if (!class_exists('Controller', false)) {
    #[\AllowDynamicProperties]
    class Controller
    {
        public $viewVars = [];
        public $paginate = [];
        public $passedArgs = [];
        public $request;
        public $modelClass;
        public $paginatedWith;

        public function set($one, $two = null)
        {
            $this->viewVars[$one] = $two;
        }

        public function paginate($object = null, $scope = [], $whitelist = [])
        {
            $named = $this->request->params['named'] ?? [];
            $order = $this->paginate['order'] ?? [];
            if (isset($named['sort'])) {
                $order = [$named['sort'] => $named['direction'] ?? 'asc'];
            }
            $this->paginatedWith = [
                'conditions' => $this->paginate['conditions'] ?? [],
                'order' => $order,
            ];
            return $this->{$this->modelClass}->find('all', [
                'conditions' => $this->paginate['conditions'] ?? [],
                'fields' => $this->paginate['fields'] ?? null,
                'order' => $order,
            ]);
        }
    }
}
if (!class_exists('Component', false)) {
    class Component {}
}
if (!class_exists('ClassRegistry', false)) {
    class ClassRegistry
    {
        public static function init($name)
        {
            return LogTestWorld::model($name);
        }
    }
}

require_once __DIR__ . '/../Lib/Tools/JsonTool.php';
require_once __DIR__ . '/../Lib/Tools/LogRedactionTool.php';
require_once __DIR__ . '/../Lib/Tools/CustomPaginationTool.php';
require_once __DIR__ . '/../Lib/Tools/LogTargetAccess.php';
require_once __DIR__ . '/../Controller/Component/IndexFilterComponent.php';

/**
 * Evaluates a find condition against one row, the way MySQL would: column
 * names and string comparisons ignore case. The EXISTS probes of
 * LogTargetAccess::readableCondition() are answered from the tables.
 */
class LogTestConditions
{
    public static function matches($conditions, array $row, $alias)
    {
        return self::all((array)$conditions, $row, $alias);
    }

    private static function all(array $conditions, array $row, $alias)
    {
        foreach ($conditions as $key => $value) {
            if (!self::one($key, $value, $row, $alias)) {
                return false;
            }
        }
        return true;
    }

    private static function one($key, $value, array $row, $alias)
    {
        if (is_int($key)) {
            return is_array($value)
                ? self::all($value, $row, $alias)
                : self::raw($value, $row, $alias);
        }
        $operator = strtoupper($key);
        if ($operator === 'AND') {
            return self::all((array)$value, $row, $alias);
        }
        if ($operator === 'OR') {
            foreach ((array)$value as $k => $v) {
                if (self::one($k, $v, $row, $alias)) {
                    return true;
                }
            }
            return false;
        }
        if ($operator === 'NOT') {
            return !self::all((array)$value, $row, $alias);
        }
        $pattern = '/^(LOWER\()?([\w.]+)\)?\s*(.*)$/i';
        if (!preg_match($pattern, trim($key), $m)) {
            throw new RuntimeException("Unsupported condition $key");
        }
        $column = strtolower(preg_replace('/^.*\./', '', $m[2]));
        $actual = strtolower((string)($row[$column] ?? ''));
        $values = array_map(function ($v) {
            return strtolower((string)$v);
        }, (array)$value);
        switch (strtoupper(trim($m[3]))) {
            case '':
            case '=':
            case 'IN':
                return in_array($actual, $values, true);
            case '!=':
            case 'NOT IN':
                return !in_array($actual, $values, true);
            case 'LIKE':
                return self::like($actual, $values[0]);
            case 'NOT LIKE':
                return !self::like($actual, $values[0]);
            case '>=':
                return $actual >= $values[0];
            case '<=':
                return $actual <= $values[0];
        }
        throw new RuntimeException("Unsupported operator in $key");
    }

    private static function like($actual, $pattern)
    {
        $regex = '';
        $length = strlen($pattern);
        for ($i = 0; $i < $length; $i++) {
            $c = $pattern[$i];
            if ($c === '\\' && $i + 1 < $length) {
                $regex .= preg_quote($pattern[++$i], '/');
            } elseif ($c === '%') {
                $regex .= '.*';
            } elseif ($c === '_') {
                $regex .= '.';
            } else {
                $regex .= preg_quote($c, '/');
            }
        }
        return (bool)preg_match('/^' . $regex . '$/s', $actual);
    }

    private static function raw($sql, array $row, $alias)
    {
        $sql = preg_replace('/\s+/', ' ', trim($sql));
        $direct = '/^EXISTS \(SELECT 1 FROM (\w+) WHERE \1\.id = (\w+)\.(\w+)'
            . ' AND \1\.org_id = (\d+)\)$/';
        $through = '/^EXISTS \(SELECT 1 FROM (\w+) INNER JOIN (\w+)'
            . ' ON \2\.id = \1\.(\w+) WHERE \1\.id = (\w+)\.(\w+)'
            . ' AND \2\.org_id = (\d+)\)$/';
        if (preg_match($direct, $sql, $m)) {
            self::assertAlias($m[2], $alias);
            $owner = LogTestWorld::row($m[1], $row[$m[3]] ?? 0);
            return $owner !== null && (int)$owner['org_id'] === (int)$m[4];
        }
        if (preg_match($through, $sql, $m)) {
            self::assertAlias($m[4], $alias);
            $record = LogTestWorld::row($m[1], $row[$m[5]] ?? 0);
            if ($record === null) {
                return false;
            }
            $owner = LogTestWorld::row($m[2], $record[$m[3]] ?? 0);
            return $owner !== null && (int)$owner['org_id'] === (int)$m[6];
        }
        throw new RuntimeException("Unsupported raw condition: $sql");
    }

    private static function assertAlias($used, $alias)
    {
        if ($used !== $alias) {
            throw new RuntimeException("Probe on $used, query is on $alias");
        }
    }
}

/** A model over one of LogTestWorld's tables; counts the queries it runs. */
class LogTestTable
{
    public $alias;
    public $table;

    public function __construct($alias, $table)
    {
        $this->alias = $alias;
        $this->table = $table;
    }

    public function find($type, array $query = [])
    {
        LogTestWorld::$queries++;
        $fields = array_map(function ($field) {
            return preg_replace('/^.*\./', '', $field);
        }, $query['fields']);
        $out = [];
        foreach (LogTestWorld::$tables[$this->table] ?? [] as $row) {
            $conditions = $query['conditions'] ?? [];
            if (!LogTestConditions::matches($conditions, $row, $this->alias)) {
                continue;
            }
            if ($type === 'list') {
                $out[$row[$fields[0]]] = $row[$fields[1]];
            } elseif ($type === 'column') {
                $out[] = $row[$fields[0]];
            } else {
                throw new RuntimeException("Unsupported find $type");
            }
        }
        return $out;
    }
}

class LogTestSharingGroup
{
    public function authorizedIds(array $user)
    {
        LogTestWorld::$queries++;
        return LogTestWorld::$sharingGroups;
    }
}

class LogTestWorld
{
    const ADMIN = [
        'id' => 100,
        'org_id' => 7,
        'email' => 'admin@orga.test',
        'Organisation' => ['id' => 7, 'name' => 'ORGA'],
        'Role' => ['perm_site_admin' => false, 'perm_admin' => true],
    ];

    const SITE_ADMIN = [
        'id' => 1,
        'org_id' => 7,
        'email' => 'root@orga.test',
        'Organisation' => ['id' => 7, 'name' => 'ORGA'],
        'Role' => ['perm_site_admin' => true, 'perm_admin' => true],
    ];

    const MODELS = [
        'Event' => ['Event', 'events'],
        'MispAttribute' => ['Attribute', 'attributes'],
        'ShadowAttribute' => ['ShadowAttribute', 'shadow_attributes'],
        'MispObject' => ['Object', 'objects'],
        'ObjectReference' => ['ObjectReference', 'object_references'],
        'EventReport' => ['EventReport', 'event_reports'],
        'Sighting' => ['Sighting', 'sightings'],
        'EventTag' => ['EventTag', 'event_tags'],
        'AttributeTag' => ['AttributeTag', 'attribute_tags'],
        'User' => ['User', 'users'],
        'AuthKey' => ['AuthKey', 'auth_keys'],
        'UserSetting' => ['UserSetting', 'user_settings'],
        'UserLoginProfile' => ['UserLoginProfile', 'user_login_profiles'],
    ];

    /** Targets ORGA's admin may read in full: [model, model_id, event_id] */
    const READABLE = [
        ['Event', 1, 1],
        ['Attribute', 10, 1],
        ['Object', 30, 1],
        ['MispObject', 30, 1],
        ['ShadowAttribute', 51, 1],
        ['ObjectReference', 60, 1],
        ['EventReport', 70, 1],
        ['Sighting', 80, 1],
        ['EventTag', 90, 1],
        ['User', 100, null],
        ['AuthKey', 300, null],
        ['UserSetting', 301, null],
        ['UserLoginProfile', 302, null],
        ['Organisation', 7, null],
        ['SharingGroup', 5, null],
    ];

    /** Targets whose values ORGA's admin may not see */
    const HIDDEN = [
        ['Event', 2, 2],
        ['Attribute', 20, 2],
        ['Object', 40, 2],
        ['ShadowAttribute', 50, 2],
        ['ObjectReference', 61, 2],
        ['EventReport', 71, 2],
        ['Sighting', 81, 2],
        ['AttributeTag', 91, 2],
        ['User', 200, null],
        ['AuthKey', 400, null],
        ['UserSetting', 401, null],
        ['UserLoginProfile', 402, null],
        ['Organisation', 8, null],
        ['SharingGroup', 6, null],
        ['Server', 1, null],
        ['Feed', 1, null],
        ['Role', 1, null],
        ['EventBlocklist', 1, null],
        ['AdminSetting', 0, null],
        ['Attribute', 999, 3],
        ['Event', 3, 3],
        ['', 0, null],
    ];

    public static $tables = [];
    public static $sharingGroups = [];
    public static $queries = 0;

    public static function reset()
    {
        self::$queries = 0;
        self::$sharingGroups = [5];
        $inEvent = function (array $map) {
            $rows = [];
            foreach ($map as $id => $eventId) {
                $rows[$id] = ['id' => $id, 'event_id' => $eventId];
            }
            return $rows;
        };
        $ofUser = function (array $map) {
            $rows = [];
            foreach ($map as $id => $userId) {
                $rows[$id] = ['id' => $id, 'user_id' => $userId];
            }
            return $rows;
        };
        self::$tables = [
            // Event 1 is ORGA's though ORGB created it, event 2 the reverse.
            'events' => [
                1 => ['id' => 1, 'org_id' => 7, 'orgc_id' => 8],
                2 => ['id' => 2, 'org_id' => 8, 'orgc_id' => 7],
            ],
            'attributes' => $inEvent([10 => 1, 20 => 2]),
            'objects' => $inEvent([30 => 1, 40 => 2]),
            'shadow_attributes' => $inEvent([50 => 2, 51 => 1]),
            'object_references' => $inEvent([60 => 1, 61 => 2]),
            'event_reports' => $inEvent([70 => 1, 71 => 2]),
            'sightings' => $inEvent([80 => 1, 81 => 2]),
            'event_tags' => $inEvent([90 => 1]),
            'attribute_tags' => $inEvent([91 => 2]),
            'users' => [
                100 => ['id' => 100, 'org_id' => 7],
                200 => ['id' => 200, 'org_id' => 8],
            ],
            'auth_keys' => $ofUser([300 => 100, 400 => 200]),
            'user_settings' => $ofUser([301 => 100, 401 => 200]),
            'user_login_profiles' => $ofUser([302 => 100, 402 => 200]),
        ];
    }

    public static function row($table, $id)
    {
        return self::$tables[$table][(int)$id] ?? null;
    }

    public static function model($name)
    {
        if ($name === 'SharingGroup') {
            return new LogTestSharingGroup();
        }
        if (!isset(self::MODELS[$name])) {
            throw new RuntimeException("No test model $name");
        }
        return new LogTestTable(...self::MODELS[$name]);
    }

    /**
     * @param array $targets [[model, model_id, event_id], ...]
     * @return array Rows with model, model_id and event_id
     */
    public static function targets(array $targets)
    {
        return array_map(function ($target) {
            return [
                'model' => $target[0],
                'model_id' => $target[1],
                'event_id' => $target[2],
            ];
        }, $targets);
    }
}

/** find() over in-memory log rows, followed by the model's own afterFind(). */
trait LogTestFind
{
    public $rows = [];
    public $finds = [];

    public function find($type = 'first', $query = [])
    {
        $this->finds[] = [$type, $query];
        $fields = null;
        if (!empty($query['fields'])) {
            $fields = array_map(function ($field) {
                return preg_replace('/^.*\./', '', $field);
            }, (array)$query['fields']);
        }
        $matched = [];
        foreach ($this->rows as $row) {
            $conditions = $query['conditions'] ?? [];
            if (!LogTestConditions::matches($conditions, $row, $this->alias)) {
                continue;
            }
            if ($fields !== null) {
                $row = array_intersect_key($row, array_flip($fields));
            }
            $matched[] = [$this->alias => $row];
        }
        if ($type === 'count') {
            return count($matched);
        }
        $matched = $this->afterFind($matched, true);
        return $type === 'first' ? ($matched[0] ?? []) : $matched;
    }
}

class LogTestRequest
{
    public $params = ['named' => [], 'controller' => '', 'action' => ''];
    public $data = [];
    public $query = [];

    public function is($type)
    {
        return false;
    }

    public function query($name)
    {
        return $this->query[$name] ?? null;
    }

    public function header($name)
    {
        return null;
    }
}

class LogTestIndexFilter extends IndexFilterComponent
{
    public $rest = false;

    public function isRest()
    {
        return $this->rest;
    }
}

class LogTestAuth
{
    private $user;

    public function __construct(array $user)
    {
        $this->user = $user;
    }

    public function user($key = null)
    {
        return $key === null ? $this->user : ($this->user[$key] ?? null);
    }
}

class LogTestRestResponse
{
    public function viewData($data, $format = null)
    {
        return $data;
    }
}

class LogTestFlash
{
    public function __call($name, $args) {}
}

/**
 * @param string $class Controller class
 * @param string $modelClass
 * @param object $model
 * @param array $user
 * @param bool $rest
 * @param array $named Named URL parameters
 * @param array $query Query string
 * @return object The controller, built without its constructor
 */
function logTestController(
    $class,
    $modelClass,
    $model,
    array $user,
    $rest,
    array $named = [],
    array $query = []
) {
    $controller = (new ReflectionClass($class))
        ->newInstanceWithoutConstructor();
    $controller->request = new LogTestRequest();
    $controller->request->params['named'] = $named;
    $controller->request->query = $query;
    $controller->modelClass = $modelClass;
    $controller->{$modelClass} = $model;
    $controller->Auth = new LogTestAuth($user);
    $controller->userRole = $user['Role'];
    $controller->RestResponse = new LogTestRestResponse();
    $controller->Flash = new LogTestFlash();
    $controller->IndexFilter = new LogTestIndexFilter();
    $controller->IndexFilter->Controller = $controller;
    $controller->IndexFilter->rest = $rest;
    return $controller;
}
