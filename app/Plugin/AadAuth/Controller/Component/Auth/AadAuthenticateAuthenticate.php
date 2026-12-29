<?php

App::uses('BaseAuthenticate', 'Controller/Component/Auth');
App::uses('RandomTool', 'Tools');
App::uses('HttpSocket', 'Network/Http');

if (session_status() == PHP_SESSION_NONE) {
	session_start();
}

class AadAuthenticateAuthenticate extends BaseAuthenticate
{

	/**
	 * Holds the application ID
	 *
	 * @var string
	 */
	protected static $client_id;

	/**
	 * Azure Active Directory Tenant ID, with Multitenant apps you can use "common" as Tenant ID, but using specific endpoint is recommended when possible
	 *
	 * @var string
	 */
	protected static $ad_tenant;

	/**
	 * Tenants allowed to log in when ad_tenant is a multi-tenant endpoint: tenant ID => list of email domains
	 *
	 * @var array
	 */
	protected static $allowed_tenants;

	/**
	 * Client Secret, remember that this expires someday unless you haven't set it not to do so
	 *
	 * @var string
	 */
	protected static $client_secret;

	/**
	 * Redirect URI
	 *
	 * @var string
	 */
	protected static $redirect_uri;

	/**
	 * Provider authentication URL
	 *
	 * @var string
	 */
	protected static $auth_provider;

	/**
	 * Provider URL for additional user details
	 *
	 * @var string
	 */
	protected static $auth_provider_user;

	/**
	 * Name of the property to use for authentication.
	 *
	 * @var string
	 */
	protected static $auth_property_name;

	/**
	 * Flag that indicates if we need to check for AD groups for defining MISP access
	 *
	 * @var bool
	 */
	protected static $check_ad_groups;

	/**
	 * AD group MISP user
	 *
	 * @var string
	 */
	protected static $misp_user;

	/**
	 * AD group MISP org admin
	 *
	 * @var string
	 */
	protected static $misp_orgadmin;

	/**
	 * AD group MISP siteadmin
	 *
	 * @var string
	 */
	protected static $misp_siteadmin;

	/**
	 * Update the MISP role when it does not match the AD group. When false, such logins are rejected
	 *
	 * @var bool
	 */
	protected static $update_user_role;

	/**
	 * Role ID to assign for each access level when updating the role
	 *
	 * @var array
	 */
	protected static $role_ids;

	public function __construct()
	{
		self::$client_id = Configure::read('AadAuth.client_id');
		self::$ad_tenant =  Configure::read('AadAuth.ad_tenant');
		self::$allowed_tenants = Configure::read('AadAuth.allowed_tenants');
		self::$client_secret =  Configure::read('AadAuth.client_secret');
		self::$redirect_uri =  Configure::read('AadAuth.redirect_uri');
		self::$auth_provider =  Configure::read('AadAuth.auth_provider');
		self::$auth_provider_user =  Configure::read('AadAuth.auth_provider_user');
		self::$misp_user =  Configure::read('AadAuth.misp_user');
		self::$misp_orgadmin =  Configure::read('AadAuth.misp_orgadmin');
		self::$misp_siteadmin =  Configure::read('AadAuth.misp_siteadmin');
		self::$check_ad_groups =  Configure::read('AadAuth.check_ad_groups');
		self::$update_user_role = (bool)Configure::read('AadAuth.update_user_role');
		self::$role_ids = [
			'siteadmin' => Configure::read('AadAuth.misp_siteadmin_role_id') ?? 1,
			'orgadmin' => Configure::read('AadAuth.misp_orgadmin_role_id') ?? 2,
			'user' => Configure::read('AadAuth.misp_user_role_id') ?? 3,
		];
		self::$auth_property_name =  Configure::read('AadAuth.auth_property_name') ?? 'userPrincipalName';

		$this->Log = ClassRegistry::init('Log');

		$this->settings['fields'] = ['username' => 'email'];
	}

	/**
	 * Log to MISP and Cake
	 * 
	 * @param string $level			Log level
	 * @param string $logmessage	Message to log
	 * @return bool result of the log action
	 */
	private function _log($level, $logmessage)
	{
		$log = [
			'org' => 'SYSTEM',
			'model' => 'User',
			'model_id' => 0,
			'email' => false,
			'action' => 'auth',
			'title' => $logmessage
		];
		$this->Log->create();
		$this->Log->saveOrFailSilently($log);
		CakeLog::write($level, $logmessage);

		return true;
	}

	/**
	 * Log non 200-ish HTTP responses
	 * 
	 * @param string 				$level			Log level
	 * @param string 				$url			Requested URL
	 * @param HttpSocketResponse 	$response		HTTP response
	 * @return bool result of the log action
	 */
	private function _logHttpError(string $level, string $url, HttpSocketResponse $response)
	{
		$this->_log($level, "POST request to url: {$url} returned HTTP code: {$response->code} with response body: {$response->body}");

		return true;
	}

	/**
	 * Find the user to authenticate with
	 * 
	 * @param CakeRequest $request The request that contains login information.
	 * @return mixed False on login failure. An array of User data on success.
	 */
	public function getUser(CakeRequest $request)
	{
		// we only proceed if called with a request to authenticate via AAD
		if (array_key_exists('AzureAD', $request->query) and $request->query['AzureAD'] == 'enable') {
			$user = $this->_getUserAad($request);
			return $user;
		} elseif (array_key_exists('code', $request->query))  // in the Azure flow
		{
			$user = $this->_getUserAad($request);
			return $user;
		}
		return false;
	}

	/**
	 * Authenticate
	 * 
	 * @param CakeRequest $request The request that contains login information.
	 * @param CakeResponse $response Unused response object.
	 * @return mixed False on login failure. An array of User data on success.
	 */
	public function authenticate(CakeRequest $request, CakeResponse $response)
	{
		return self::getUser($request);
	}

	/**
	 * Get the AAD user
	 * 
	 * @param CakeRequest $request The request that contains login information.
	 * @return mixed False on login failure. An array of User data on success.
	 */
	private function _getUserAad(CakeRequest $request)
	{
		// Refuse to proceed if redirect_uri isn't HTTPS. The authorization code and
		// access token both travel via this URI at different stages of the flow;
		// allowing it to be HTTP would mean those values cross the network in
		// plaintext. This is checked once, up front, so it covers every branch below
		// rather than relying on each call site to remember to check.
		if (!self::_isHttpsUri(self::$redirect_uri)) {
			$this->_log("error", "AadAuth.redirect_uri must use HTTPS; refusing to proceed with AAD authentication.");
			return false;
		}

		if ($this->_isMultiTenant() && (empty(self::$allowed_tenants) || !is_array(self::$allowed_tenants))) {
			$this->_log("error", "AadAuth.allowed_tenants must be set when AadAuth.ad_tenant is '" . self::$ad_tenant . "'; refusing to proceed with AAD authentication.");
			return false;
		}

		if (!headers_sent()) {
			if (!isset($_GET["code"]) and !isset($_GET["error"])) {
				// Generate a dedicated, single-use, cryptographically random anti-CSRF
				// state value. This MUST NOT be the session ID (or derived from it):
				// the session ID is itself a long-lived credential, and embedding it in
				// this URL would expose it via browser history, Referer headers, and
				// access/proxy logs along the redirect chain to and from Azure AD —
				// turning any such leak into full session hijacking instead of, at
				// worst, a single forged OAuth callback. Storing a separate nonce in
				// session data also lets us safely regenerate the session ID later,
				// at the point of successful login, without breaking this check.
				$state = RandomTool::random_str(true, 64);
				$_SESSION['AadAuth']['state'] = $state;

				$url = self::$auth_provider . self::$ad_tenant . "/oauth2/v2.0/authorize?";
				$url .= "state=" . urlencode($state);
				// openid adds the ID token, which tells the tenant of the user
				$url .= "&scope=" . ($this->_isMultiTenant() ? "openid%20User.Read" : "User.Read");
				$url .= "&response_type=code";
				$url .= "&approval_prompt=auto";
				$url .= "&client_id=" . self::$client_id;
				$url .= "&redirect_uri=" . urlencode(self::$redirect_uri);
				header("Location: " . $url);  //So off you go my dear browser and welcome back for round two after some redirects at Azure end
				$this->_log("info", "Redirect to Azure for authentication.");
				exit; // we need to exit once the header to redirect to Azure is sent

			} elseif (isset($_GET["error"])) {  //Second load of this page begins, but hopefully we end up to the next elseif section...
				// Don't log raw, attacker-controlled $_GET content verbatim: it allows
				// arbitrary log injection/forging. Log only the specific, expected
				// OAuth error fields, sanitized and length-limited.
				$error = isset($_GET['error']) && is_string($_GET['error']) ? $_GET['error'] : 'unknown';
				$errorDescription = isset($_GET['error_description']) && is_string($_GET['error_description']) ? $_GET['error_description'] : '';
				$sanitize = function ($value) {
					return mb_substr(preg_replace('/[\x00-\x1F\x7F]/', '', $value), 0, 200);
				};
				$this->_log("warning", "Return from Azure redirect. Error received at the beginning of second stage. error: " . $sanitize($error) . " error_description: " . $sanitize($errorDescription));
				unset($_SESSION['AadAuth']['state']);
				return false;
			} elseif (
				isset($_GET["state"], $_SESSION['AadAuth']['state'])
				and is_string($_GET["state"])
				and hash_equals($_SESSION['AadAuth']['state'], $_GET["state"])
			) {
				// Single-use: invalidate immediately so this state value cannot be replayed.
				unset($_SESSION['AadAuth']['state']);
				//Verifying the received tokens with Azure and finalizing the authentication part
				$params = [
					'grant_type' => 'authorization_code',
					'client_id' => self::$client_id,
					'redirect_uri' => self::$redirect_uri,
					'code' => $_GET["code"],
					'client_secret' => self::$client_secret
				];

				$options = [
					'header'  => [
						'Content-Type' => 'application/x-www-form-urlencoded'
					]
				];
				$url = self::$auth_provider . self::$ad_tenant . "/oauth2/v2.0/token";

				$response = ($this->_createHttpSocket())->post($url, $params, $options);

				if (!$response->isOk()) {
					$this->_log("warning", "Error received during Bearer token fetch (context).");
					$this->_logHttpError("debug", $url, $response);
					return false;
				}

				$authdata = json_decode($response->body, true);
				if (isset($authdata["error"])) {
					$this->_log("warning", "Error received during Bearer token fetch (authdata).");
					$this->_log("debug", "Response: " . json_encode($authdata["error"]));
					return false;
				}

				$this->_log("info", "Fetching user data from Azure.");

				$options = [
					'header'  => [
						'Accept' => 'application/json',
						'Authorization' => 'Bearer ' . $authdata["access_token"]
					]
				];
				$url = self::$auth_provider_user . "/v1.0/me";

				$response = ($this->_createHttpSocket())->get($url, null, $options);

				if (!$response->isOk()) {
					$this->_log("warning", "Error received during user data fetch.");
					$this->_logHttpError("debug", $url, $response);
					return false;
				}

				$userdata = json_decode($response->body, true);  //This should now contain your logged on user information
				if (isset($userdata["error"])) {
					$this->_log("warning", "User data fetch contained an error.");
					$this->_log("debug", "Response: " . json_encode($userdata["error"]));
					return false;
				}

				$mispUsername = false;
				$accessLevel = false;
				if (isset($userdata[self::$auth_property_name])) {
					$authProperty = $userdata[self::$auth_property_name];

					if (!$this->_isTenantAllowed($authdata, $authProperty)) {
						return false;
					}

					/*
					 * TODO: add code to create users that exist in AAD but not in MISP
					 * 		 similar as in ApacheShibbAuthenticate
					 */

					if (self::$check_ad_groups) {
						$accessLevel = $this->_checkAdGroup($authdata);
						if ($accessLevel) {
							$mispUsername = $authProperty;
							$this->_log("info", "Successful AAD group check for ${mispUsername}");
						}
					} else {
						$mispUsername = $authProperty;
					}

					if ($mispUsername) {
						$this->_log("info", "Attempt AAD authentication for ${mispUsername}");
						$user = $this->_findUser($mispUsername);
						if ($user && self::$check_ad_groups) {
							$user = $this->_reconcileRole($user, $accessLevel, $mispUsername);
						}
						if ($user) {
							$this->_log("info", "AAD authentication successful for ${mispUsername}");
							// Rotate the session ID now that the user is authenticated, to
							// prevent session fixation. Safe to do here since the state
							// check above no longer depends on the session ID staying fixed.
							session_regenerate_id(true);
						}
						return $user;
					}
				}
			}
		}

		// fall back
		return false;
	}

	/**
	 * Check whether ad_tenant lets accounts of any tenant sign in
	 *
	 * @return bool
	 */
	private function _isMultiTenant()
	{
		$multiTenant = [
			'common',
			'organizations',
			'consumers',
			'9188040d-6c67-4c5b-b112-36a304b66dad', // tenant ID of personal Microsoft accounts
		];
		return in_array(strtolower(trim((string)self::$ad_tenant, " /")), $multiTenant, true);
	}

	/**
	 * Check that the tenant of the user is allowed, and may vouch for the domain of the given identity
	 *
	 * With a specific ad_tenant, Microsoft already refuses accounts from elsewhere.
	 *
	 * @param array $authdata The authdata array received from Azure
	 * @param mixed $identity Email address or user principal name
	 * @return bool
	 */
	private function _isTenantAllowed(array $authdata, $identity)
	{
		if (!$this->_isMultiTenant()) {
			return true;
		}

		$claims = $this->_idTokenClaims($authdata);
		$tenantId = $claims['tid'] ?? null;
		if (!$this->_isObjectId($tenantId) || ($claims['aud'] ?? null) !== self::$client_id) {
			$this->_log("warning", "Could not determine the AAD tenant of the user, login rejected.");
			return false;
		}

		$allowedTenants = array_change_key_case((array)self::$allowed_tenants, CASE_LOWER);
		$domains = $allowedTenants[strtolower($tenantId)] ?? null;
		if (empty($domains) || !is_array($domains)) {
			$this->_log("warning", "AAD tenant {$tenantId} is not in AadAuth.allowed_tenants, login rejected.");
			return false;
		}

		$at = is_string($identity) ? strrpos($identity, '@') : false;
		$domain = $at === false ? '' : strtolower(substr($identity, $at + 1));
		if ($domain === '' || !in_array($domain, array_map('strtolower', $domains), true)) {
			$this->_log("warning", "AAD tenant {$tenantId} is not allowed to log in users of this email domain, login rejected.");
			return false;
		}

		return true;
	}

	/**
	 * Read the claims of the ID token
	 *
	 * The signature is not checked: the token must come straight from the token endpoint over TLS, never from the browser.
	 *
	 * @param array $authdata The authdata array received from Azure
	 * @return array Empty if there is no valid token
	 */
	private function _idTokenClaims(array $authdata)
	{
		$idToken = $authdata['id_token'] ?? null;
		$parts = is_string($idToken) ? explode('.', $idToken) : [];
		if (count($parts) !== 3) {
			return [];
		}
		$claims = json_decode((string)base64_decode(strtr($parts[1], '-_', '+/')), true);
		return is_array($claims) ? $claims : [];
	}

	/**
	 * Lookup the AAD groups this user belongs to
	 * 
	 * @param array $authdata The authdata array received from Azure
	 * @return string|false Highest access level granted by the groups (siteadmin, orgadmin or user), false if none
	 */
	private function _checkAdGroup($authdata)
	{
		$this->_log("info", "Fetching user group data from Azure.");
		$options = [
			'header'  => [
				'Accept' => 'application/json',
				'Authorization' => 'Bearer ' . $authdata["access_token"]
			]
		];

		// Ordered from the highest access level to the lowest
		$groups = [
			'siteadmin' => self::$misp_siteadmin,
			'orgadmin' => self::$misp_orgadmin,
			'user' => self::$misp_user,
		];
		$matched = [];

		// Group names are not unique, so they must not decide which role is assigned
		if (self::$update_user_role) {
			foreach ($groups as $configuredGroup) {
				if (!empty($configuredGroup) && !$this->_isObjectId($configuredGroup)) {
					$this->_log("error", "AadAuth.update_user_role requires the AAD groups to be configured by object ID, login rejected.");
					return false;
				}
			}
		}

		$has_next_page = true;
		$url = self::$auth_provider_user . "/v1.0/me/memberOf";
		while ($has_next_page) {
			$response = ($this->_createHttpSocket())->get($url, array(), $options);

			if (!$response->isOk()) {
				$this->_log("warning", "Error received during user group data fetch.");
				$this->_logHttpError("debug", $url, $response);
				return false;
			}

			$groupdata = json_decode($response->body, true);  //This should now contain your logged on user memberOf (groups) information
			if (isset($groupdata["error"])) {
				$this->_log("warning", "Group data fetch contained an error.");
				$this->_log("debug", "Response: " . json_encode($groupdata["error"]));
				return false;
			}

			foreach ($groupdata["value"] as $group) {
				foreach ($groups as $level => $configuredGroup) {
					if ($this->_isGroup($group, $configuredGroup)) {
						$matched[$level] = true;
					}
				}
			}

			$has_next_page = array_key_exists("@odata.nextLink", $groupdata);
			if ($has_next_page) {
				$url = $groupdata["@odata.nextLink"];
			}
		}

		foreach ($groups as $level => $configuredGroup) {
			if (isset($matched[$level])) {
				return $level;
			}
		}

		$this->_log("warning", "The user is not a member of any of the MISP AAD groups.");

		return false;
	}

	/**
	 * Check whether an AAD group is the configured one, by object ID if one is configured, by name otherwise
	 *
	 * @param array $group Group as returned by Microsoft Graph
	 * @param mixed $configuredGroup Object ID or display name
	 * @return bool
	 */
	private function _isGroup(array $group, $configuredGroup)
	{
		if (!is_string($configuredGroup) || $configuredGroup === '') {
			return false;
		}
		if ($this->_isObjectId($configuredGroup)) {
			return strtolower($group['id'] ?? '') === strtolower($configuredGroup);
		}
		return ($group['displayName'] ?? null) === $configuredGroup;
	}

	/**
	 * @param mixed $value
	 * @return bool
	 */
	private function _isObjectId($value)
	{
		return is_string($value) && preg_match('/^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$/iD', $value) === 1;
	}

	/**
	 * Access level a MISP role stands for
	 *
	 * @param array $role
	 * @return string siteadmin, orgadmin or user
	 */
	private function _roleAccessLevel(array $role)
	{
		if (!empty($role['perm_site_admin'])) {
			return 'siteadmin';
		}
		return empty($role['perm_admin']) ? 'user' : 'orgadmin';
	}

	/**
	 * Make sure the MISP role matches the access level granted by the AAD groups
	 *
	 * With update_user_role the user gets exactly the configured role, otherwise any role of that level is accepted.
	 *
	 * @param array $user
	 * @param string $accessLevel
	 * @param string $mispUsername
	 * @return array|false The user, with the new role if it was updated. False if the login has to be rejected
	 */
	private function _reconcileRole(array $user, $accessLevel, $mispUsername)
	{
		$currentLevel = $this->_roleAccessLevel($user['Role']);
		$roleId = self::$role_ids[$accessLevel];
		if ($currentLevel === $accessLevel && (!self::$update_user_role || $user['role_id'] == $roleId)) {
			return $user;
		}

		$mismatch = "MISP role {$user['role_id']} ({$currentLevel}) of {$mispUsername} does not match the AAD group ({$accessLevel})";
		if (!self::$update_user_role || !empty($user['disabled'])) {
			$this->_log("warning", "{$mismatch}, login rejected.");
			return false;
		}

		$userModel = ClassRegistry::init($this->settings['userModel']);
		$role = $userModel->Role->find('first', [
			'conditions' => ['Role.id' => $roleId],
			'recursive' => -1,
		]);
		if (empty($role['Role']) || $this->_roleAccessLevel($role['Role']) !== $accessLevel) {
			$this->_log("error", "{$mismatch}, but role {$roleId} is missing or is not a valid {$accessLevel} role. Login rejected.");
			return false;
		}

		// updateField() saves without org_id, so the User model does not enforce this
		if (
			$accessLevel === 'siteadmin' &&
			Configure::read('Security.limit_site_admins_to_host_org') &&
			$user['org_id'] != Configure::read('MISP.host_org_id')
		) {
			$this->_log("warning", "{$mismatch}, but site admin roles are limited to the host org. Login rejected.");
			return false;
		}

		$userModel->updateField($user, 'role_id', $roleId);
		$this->_log("warning", "MISP role of {$mispUsername} changed from {$user['role_id']} to {$roleId} based on the AAD group ({$accessLevel}).");

		return $this->_findUser($mispUsername);
	}

	/**
	 * Check whether a URI uses the https scheme
	 *
	 * @param mixed $uri The URI to check
	 * @return bool True if $uri is a string with an https scheme
	 */
	private static function _isHttpsUri($uri)
	{
		if (!is_string($uri) || $uri === '') {
			return false;
		}
		$scheme = parse_url($uri, PHP_URL_SCHEME);
		return is_string($scheme) && strtolower($scheme) === 'https';
	}

	/**
	 * Create HttpSocket with proxy settings
	 * 
	 * @return HttpSocket
	 */
	protected function _createHttpSocket()
	{
		$httpSocket = new HttpSocket();
		$proxy = Configure::read('Proxy');
		if (isset($proxy['host']) && !empty($proxy['host'])) {
			$httpSocket->configProxy($proxy['host'], $proxy['port'], $proxy['method'], $proxy['user'], $proxy['password']);
		}

		return $httpSocket;
	}
}
