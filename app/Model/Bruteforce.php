<?php
App::uses('AppModel', 'Model');
App::uses('ConnectionManager', 'Model');
App::uses('Sanitize', 'Utility');

class Bruteforce extends AppModel
{
    /** users.email and bruteforces.username */
    const USERNAME_MAX_LENGTH = 255;

    /**
     * The one form an address is stored and matched under: MariaDB's LOWER()
     * and PHP's strtolower() disagree beyond ASCII.
     */
    public function usernameKey($username)
    {
        return mb_strtolower(trim($username));
    }

    /**
     * Whether a failed login with this name may be stored and logged. Whitespace counts:
     * the stored key is trimmed, the log title is not.
     *
     * @param mixed $username
     * @return bool
     */
    public function acceptsUsername($username)
    {
        return is_string($username) && mb_strlen($username, 'UTF-8') <= self::USERNAME_MAX_LENGTH;
    }

    public function insert($username)
    {
        $this->Log = ClassRegistry::init('Log');
        $ip = $this->_remoteIp();
        $expire = Configure::check('SecureAuth.expire') ? Configure::read('SecureAuth.expire') : 300;
        $amount = Configure::check('SecureAuth.amount') ? Configure::read('SecureAuth.amount') : 5;
        $expireTime = time() + $expire;
        $expireTime = date('Y-m-d H:i:s', $expireTime);
        $bruteforceEntry = array(
            'ip' => $ip,
            'username' => $this->usernameKey($username),
            'expire' => $expireTime
        );
        $this->save($bruteforceEntry);
        $title = 'Failed login attempt using username ' . $username . ' from IP: ' . $ip . '.';
        $this->UserLoginProfile = ClassRegistry::init('UserLoginProfile');
        $change = $this->UserLoginProfile->profileForLog();
        if ($this->isBlocklisted($username)) {
            $title .= ' Blocked against bruteforcing.';
            $change['details'] = 'This has tripped the bruteforce protection after  ' . $amount . ' failed attempts. The source IP/username is now blocklisted for ' . $expire . ' seconds.';
        }
        // lookup the real user details
        $this->User = ClassRegistry::init('User');
        $user = $this->User->find('first', array(
            'conditions' => array('User.email' => $username),
            'fields' => array('User.id', 'Organisation.name', 'User.email'),
            'recursive' => 0));
        if ($user) {
            $user = array_merge($user, $user['User']);
            $userId = $user['User']['id'];
        } else {
            $user = 'SYSTEM';
            $userId = 0;
        }
        $this->Log->createLogEntry(
            $user,
            'login_fail',
            'User',
            $userId,
            $title,
            json_encode($change));
    }

    public function clean()
    {
        $expire = date('Y-m-d H:i:s', time());
        // Two branches used to differ only in how they spelled a backtick and a
        // quote. The datasource already knows both.
        $db = $this->getDataSource();
        $this->query(sprintf(
            'DELETE FROM %s WHERE %s <= %s;',
            $db->name('bruteforces'),
            $db->name('expire'),
            $db->value($expire, 'string')
        ));
    }

    public function isBlocklisted($username)
    {
        // first remove old expired rows
        $this->clean();
        // count
        $ip = $this->_remoteIp();
        $params = array(
            'conditions' => array(
            'Bruteforce.ip' => $ip,
            'Bruteforce.username' => $this->usernameKey($username))
        );
        $count = $this->find('count', $params);
        $amount = Configure::check('SecureAuth.amount') ? Configure::read('SecureAuth.amount') : 5;
        if ($count >= $amount) {
            return true;
        } else {
            return false;
        }
    }

    /**
     * Counts a second-factor attempt against the account, whatever address it
     * comes from. False once the account's budget for the window is spent.
     *
     * @param int $userId
     * @return bool
     */
    public function claimOtpAttempt($userId)
    {
        $expire = Configure::check('SecureAuth.expire') ? Configure::read('SecureAuth.expire') : 300;
        $amount = Configure::check('SecureAuth.amount') ? Configure::read('SecureAuth.amount') : 5;
        $redis = RedisTool::init();
        $key = 'misp:otp:attempts:' . $userId;
        // Counted before the code is checked, so parallel guesses cannot overrun the budget.
        $count = $redis->incr($key);
        if ($redis->ttl($key) < 0) {
            $redis->expire($key, (int)$expire);
        }
        return $count <= $amount;
    }

    /**
     * @param int $userId
     */
    public function clearOtpAttempts($userId)
    {
        RedisTool::init()->del('misp:otp:attempts:' . $userId);
    }
}
