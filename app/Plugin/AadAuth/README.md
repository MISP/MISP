# Configure Azure AD to use Single Sign-On (SSO) for MISP

This plugin enables authentication with an Azure Active Directory (now called [Entra-ID](https://www.microsoft.com/en-us/security/business/identity-access/microsoft-entra-id)) server. Under the hood it uses oAuth2. There are still a number of rough edges but in general the plugin works.

It supports verification if a user has the proper ‘MISP AD’ groups. Users should already exist in MISP. Future enhancement could include auto-create users

## Azure AD — App Registration Configuration

In Azure, add a new App Registration. Select Web and set the Redirect URI to your MISP server login page `https://misp.yourdomain.com/users/login`. The MISP instance does not need to be publicly accessible if it is reachable by your browser. The redirect URI that you specify here must be the same as used in the MISP configuration (including `/users/login`). You can add as many redirect URIs as needed, meaning you can have multiple MISP servers use the same Azure App.

![AppReg Configuration](.images/Picture29.png)

On the Overview page of the new MISP App Registration capture the following information.

- [x] Application (client) ID
- [x] Directory (tenant) ID

![Client & Tenant Id](.images/Picture30.png)

Under Manage in the MISP App Registration, select Certificates & secrets and then add a new client secret, set a valid date on the Secret of your choosing, in this example I have selected 3 months.

![App Secret](.images/Picture31.png)

Make a note of the secret in the Value column before clicking off of this page.

- [x] Secret.Value

### Add group permissions (Optional)

If you want to limit access to users belonging to certain AD groups, then add the permissions to query the group data.

In the application details, select API permissions, Add a permission, click Microsoft Graph, Delegated permissions and add the permission `Group.Read.All`.

![Graph Permissions](.images/Picture32.png)

Once that’s done, in the API permissions screen, click the “Grant admin consent”.

![Grant Consent](.images/Picture33.png)

Create the following groups in Azure AD, these can be called anything you like following your standard naming convention. We will configure these later in the config.php.

![Azure AD Groups](.images/Picture34.png)

Make a name of your groups, we'll need these later.

- [x] Misp Users
- [x] Misp Org Admins
- [x] Misp Site Admins

## Enable the AAD Plugin for MISP

On your Ubuntu server switch user to misp.

```BASH
su misp
```

Enter the MISP user password that we recorded after MISP finished installing.

```TEXT
The LOCAL system credentials:
User: misp
Password: f37827f21bfea08f4f11bb749b132772523b665f7a151c05ca3e3f0d65b299a2 
```

![Login as misp](.images/Picture35.png)

**Warning: Before continuing with the next step make a backup of the original `config.php` file**

```BASH
sudo cp /var/www/MISP/app/Config/config.php /var/www/MISP/app/Config/config.orig.php
```

Now open the config.php file to make some changes.

```BASH
sudo nano /var/www/MISP/app/Config/config.php
```

Add the following configuration under security:

```PHP
'auth' =>
    array (
      0 => 'AadAuth.AadAuthenticate',
    ),
```

![AadAuthenticate](.images/Picture37.png)

Scroll down to near the bottom of the page and add in the following configuration:

```PHP
'AadAuth' =>
  array (
    'client_id' => '', // Client ID (see Azure AD)
    'ad_tenant' => '', // Directory ID (see Azure AD)
    // 'allowed_tenants' => array('<tenant ID>' => array('example.com')), // Only for a multi-tenant ad_tenant, see Security considerations
    'client_secret' => '', // Client secret (see Azure AD)
    'redirect_uri' => 'https://misp.mydomain.com/users/login', // Your MISP URI, must be the same as in Azure AD
    'auth_provider' => 'https://login.microsoftonline.com/', // No change required
    'auth_provider_user' => 'https://graph.microsoft.com/', // No change required
    'misp_user' => 'Misp Users', // The AD group for MISP users
    'misp_orgadmin' => 'Misp Org Admins', // The AD group for MISP administrators
    'misp_siteadmin' => 'Misp Site Admins', // The AD group for MISP site administrators
    'check_ad_groups' => true, // Should we check if the user belongs to one of the above AD groups?
    'update_user_role' => false, // Set the MISP role from the AD group on every login? If false, logins with a role that does not match the group are rejected. If true, the AD groups above must be set by object ID, not by name
    'misp_user_role_id' => 3, // Role ID to assign to MISP users
    'misp_orgadmin_role_id' => 2, // Role ID to assign to MISP administrators
    'misp_siteadmin_role_id' => 1, // Role ID to assign to MISP site administrators
    'auth_property_name' => 'userPrincipalName' // The name of the property to use for authentication. The value must be either 'mail' or 'userPrincipalName'
  ),
```

Add the information we made a note of earlier when creating the `App Registration` and optionally the Azure AD groups you created.

![AadAuth.configuration](.images/Picture38.png)

All fields need to match explicitly without any leading or trailing whitespace, if you added the groups these are case-sensitive.

### Role enforcement

When `check_ad_groups` is enabled, the MISP role of the user is checked against their AD group on every AAD login. If the user belongs to several of the MISP groups, the most privileged one applies.

With `update_user_role => false` (default), the role has to match the group, otherwise the login is rejected and the mismatch is logged:

| AD group | Matching MISP roles |
|---|---|
| `misp_siteadmin` | Roles with the site admin permission |
| `misp_orgadmin` | Roles with the admin permission, but not site admin |
| `misp_user` | Any other role, for example `User`, `Publisher` or `Read Only` |

With `update_user_role => true`, AAD decides the role: the user always gets the role set in `misp_user_role_id`, `misp_orgadmin_role_id` or `misp_siteadmin_role_id`. These default to the built-in `User` (3), `Org Admin` (2) and `admin` (1) roles. Any other role assigned manually in MISP, such as `Publisher` or `Sync user`, is overwritten at the next AAD login. The login is rejected if the configured role does not exist or does not match the group according to the table above, or if it is a site admin role, `Security.limit_site_admins_to_host_org` is enabled and the user is not in the host org.

**When upgrading:** users whose role does not match their AD group can no longer log in until their role or group is corrected, or `update_user_role` is enabled. Check this for your site admins first.

AD group names are not unique, so anyone able to create a group could reuse the name of a MISP group. The group settings also accept the object ID of the group instead of its name, which is recommended in general and **required** when `update_user_role` is enabled: all AAD logins are rejected if any of the groups is then configured by name.

Roles are only checked at login. Existing sessions and authentication keys are not affected by a group change until the user logs in again, so disable the MISP account to revoke access immediately.

### Disable users password change
By default MISP will still create a password for the user, when enrolling a new user on MISP, uncheck the _"Send credentials automatically"_ checkbox.

![Send credentials automatically](.images/Picture39.png)

Additionally, it is recommended to set the following settings in the MISP config:

* `MISP.disableUserSelfManagement => true`: Removes the ability of users to change their user settings and reset their authentication keys.
* `MISP.disable_user_login_change => true`: Removes the ability of users to change their username (email), except for site admins.
* `MISP.disable_user_password_change => true`: Removes the ability of users to change their own password.

This way users will not be able to change their passwords and by-pass the AAD login flow.

## Security considerations

Set `ad_tenant` to the ID of your own tenant, and register the application as single-tenant, unless users of several tenants have to log in.

With `common`, `organizations` or `consumers`, accounts of any tenant can reach MISP. The administrator of a tenant freely chooses the `mail` of its users and the names of its groups, so neither proves anything about an account from an unknown tenant. `allowed_tenants` is therefore required with these values, and all AAD logins are rejected without it. It lists the tenants that may log in, and the email domains each of them may log in:

```PHP
'ad_tenant' => 'organizations',
'allowed_tenants' => array(
  '11111111-2222-3333-4444-555555555555' => array('example.com', 'example.org'),
  '66666666-7777-8888-9999-000000000000' => array('partner.example'),
),
```

The domain is that of the property set in `auth_property_name`. Subdomains have to be listed separately. Only assign a domain to the tenant of the organisation that owns it: the administrators of that tenant can log in as any MISP user of the domain, limited only by the role check above.

`allowed_tenants` has no effect when `ad_tenant` is a specific tenant.

Prefer object IDs over names for the group settings. An object ID belongs to a single tenant, so if several tenants have to log in with `check_ad_groups` enabled, the groups can only be matched by name.

## Known problems
### tls_process_server_certificate:certificate verify failed in CakeSocket.php

If you encounter an error `error:1416F086:SSL routines:tls_process_server_certificate:certificate verify failed in [/var/www/MISP/app/Lib/cakephp/lib/Cake/Network/CakeSocket.php, line 504]` then this most likely means the plugin is unable to verify the remote server certificate, in this case the certificate from Microsoft. This can happen when you're behind a corporate proxy server with TLS inspection. The solution is to include the certificate of your proxy into the `/var/www/MISP/app/Lib/cakephp/lib/Cake/Config/cacert.pem` (or what you have defined as ca_path) file.

```
cat /etc/pki/ca-trust/corporate.pem >> /var/www/MISP/app/Lib/cakephp/lib/Cake/Config/cacert.pem
```

# Create users via the MISP REST API

Because users already need to exist in MISP before they can authenticate with AAD it can be useful to provision them in an automated fashion. This can be done by creating the users via the MISP REST API. The below `curl` command provides an example on how to do this. Note that you need an API key.

```
curl -k -d '{"email":"newuser@mycompany.com", "role_id":"3", "org_id":"1", "enable_password":"1", "change_pw":"0"}' -H "Authorization: API_KEY"  -H "Accept: application/json" -H "Content-type: application/json" -X POST https://misp.mycompany.com/admin/users/add
```
