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
	 * Flag that indicates if membership through nested AD groups counts too
	 *
	 * @var bool
	 */
	protected static $check_nested_groups;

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

	public function __construct()
	{
		self::$client_id = Configure::read('AadAuth.client_id');
		self::$ad_tenant =  Configure::read('AadAuth.ad_tenant');
		self::$client_secret =  Configure::read('AadAuth.client_secret');
		self::$redirect_uri =  Configure::read('AadAuth.redirect_uri');
		self::$auth_provider =  Configure::read('AadAuth.auth_provider');
		self::$auth_provider_user =  Configure::read('AadAuth.auth_provider_user');
		self::$misp_user =  Configure::read('AadAuth.misp_user');
		self::$misp_orgadmin =  Configure::read('AadAuth.misp_orgadmin');
		self::$misp_siteadmin =  Configure::read('AadAuth.misp_siteadmin');
		self::$check_ad_groups =  Configure::read('AadAuth.check_ad_groups');
		self::$check_nested_groups =  (bool)Configure::read('AadAuth.check_nested_groups');
		self::$auth_property_name =  Configure::read('AadAuth.auth_property_name') ?? 'userPrincipalName';

		$this->Log = ClassRegistry::init('Log');
		$this->Log->create();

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
				$url .= "&scope=User.Read";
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
				if (isset($userdata[self::$auth_property_name])) {
					$authProperty = $userdata[self::$auth_property_name];

					/*
					 * TODO: add code to create users that exist in AAD but not in MISP
					 * 		 similar as in ApacheShibbAuthenticate
					 */

					if (self::$check_ad_groups) {
						if ($this->_checkAdGroup($authdata)) {
							$mispUsername = $authProperty;
							$this->_log("info", "Successful AAD group check for ${mispUsername}");
						}
					} else {
						$mispUsername = $authProperty;
					}

					if ($mispUsername) {
						$this->_log("info", "Attempt AAD authentication for ${mispUsername}");
						$user = $this->_findUser($mispUsername);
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
	 * Lookup the AAD groups this user belongs to
	 * 
	 * @param array $authdata The authdata array received from Azure
	 * @return mixed False if no MISP groups have been found; String if a group was found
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

		$has_next_page = true;
		// memberOf only lists direct memberships, transitiveMemberOf includes nested groups
		$url = self::$auth_provider_user . (self::$check_nested_groups ? "/v1.0/me/transitiveMemberOf" : "/v1.0/me/memberOf");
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

			// Now check if the user has any of the MISP AAD groups enabled
			foreach ($groupdata["value"] as $group) {
				// Graph returns a null displayName for objects the app may not read. Such a
				// value would loosely match a role group that is not configured.
				if (!isset($group["displayName"]) || $group["displayName"] === "") {
					continue;
				}
				$groupdisplayName = $group["displayName"];
				if ($groupdisplayName == self::$misp_siteadmin) {
					return self::$misp_siteadmin;
				}
				if ($groupdisplayName == self::$misp_orgadmin) {
					return self::$misp_orgadmin;
				}
				if ($groupdisplayName == self::$misp_user) {
					return self::$misp_user;
				}
			}

			$has_next_page = array_key_exists("@odata.nextLink", $groupdata);
			if ($has_next_page) {
				$url = $groupdata["@odata.nextLink"];
			}
		}

		$this->_log("warning", "The user is not a member of any of the MISP AAD groups.");

		return false;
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
	private function _createHttpSocket()
	{
		$httpSocket = new HttpSocket();
		$proxy = Configure::read('Proxy');
		if (isset($proxy['host']) && !empty($proxy['host'])) {
			$httpSocket->configProxy($proxy['host'], $proxy['port'], $proxy['method'], $proxy['user'], $proxy['password']);
		}

		return $httpSocket;
	}
}
