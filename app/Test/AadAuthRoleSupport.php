<?php
// Stubs and fakes for AadAuthRoleTest, loaded only in its separate processes.

if (!class_exists('App', false)) {
    class App
    {
        public static function uses($class, $package)
        {
        }
    }
}

if (!class_exists('Configure', false)) {
    class Configure
    {
        private static $values = array();

        public static function read($key)
        {
            return isset(self::$values[$key]) ? self::$values[$key] : null;
        }

        public static function write($key, $value)
        {
            self::$values[$key] = $value;
        }
    }
}

if (!class_exists('ClassRegistry', false)) {
    class ClassRegistry
    {
        public static $instances = array();

        public static function init($name)
        {
            return self::$instances[$name];
        }

        public static function reset()
        {
            self::$instances = array();
        }
    }
}

if (!class_exists('CakeLog', false)) {
    class CakeLog
    {
        public static function __callStatic($name, $args)
        {
        }
    }
}

if (!class_exists('CakeRequest', false)) {
    class CakeRequest
    {
    }
}

if (!class_exists('BaseAuthenticate', false)) {
    class BaseAuthenticate
    {
        public $settings = array('userModel' => 'User');

        protected function _findUser($username, $password = null)
        {
            return false;
        }
    }
}

require_once __DIR__ . '/../Plugin/AadAuth/Controller/Component/Auth/AadAuthenticateAuthenticate.php';

class AadAuthRoleFakeSocket
{
    public $pages = array();
    public $tokens = array();

    public function post($uri)
    {
        return new AadAuthRoleFakeResponse($this->tokens);
    }

    public function get($uri)
    {
        return new AadAuthRoleFakeResponse($this->pages[$uri]);
    }
}

class AadAuthRoleFakeResponse
{
    public $body;
    public $code = 200;

    public function __construct(array $body)
    {
        $this->body = json_encode($body);
    }

    public function isOk()
    {
        return true;
    }
}

class AadAuthRoleFakeLog
{
    public $titles = array();

    public function create()
    {
    }

    public function saveOrFailSilently($data)
    {
        $this->titles[] = $data['title'];
    }
}

class AadAuthRoleFakeRoleModel
{
    public $roles = array(
        1 => array('id' => 1, 'perm_site_admin' => true, 'perm_admin' => true),
        2 => array('id' => 2, 'perm_site_admin' => false, 'perm_admin' => true),
        3 => array('id' => 3, 'perm_site_admin' => false, 'perm_admin' => false),
        4 => array('id' => 4, 'perm_site_admin' => false, 'perm_admin' => false),
    );

    public function find($type, $query)
    {
        $id = $query['conditions']['Role.id'];
        return isset($this->roles[$id]) ? array('Role' => $this->roles[$id]) : array();
    }
}

class AadAuthRoleFakeUserModel
{
    public $Role;
    public $row;
    public $updates = array();

    public function updateField(array $user, $name, $value)
    {
        $this->updates[] = array($user['id'], $name, $value);
        $this->row[$name] = $value;
    }
}

class AadAuthRoleTestAuth extends AadAuthenticateAuthenticate
{
    public $Log;
    public $model;
    public $socket;

    protected function _createHttpSocket()
    {
        return $this->socket;
    }

    protected function _findUser($username, $password = null)
    {
        $user = $this->model->row;
        $user['Role'] = $this->model->Role->roles[$user['role_id']];
        return $user;
    }
}
