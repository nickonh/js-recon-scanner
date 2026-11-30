/**
 * findingCatalog.js - Catalogo de fichas de validacion (solo lectura).
 * Cada familia describe como validar manualmente un hallazgo con comandos
 * que NO modifican estado en el objetivo. El valor del hallazgo solo se
 * inserta en un comando si cumple una lista segura; si no, se usa <VALOR>.
 */

var SCOPE_NOTICE = 'Run only against systems within the authorized scope. The commands are read-only, but they still generate traffic.';

var SAFE_VALUE_DEFAULT = /^[A-Za-z0-9_\-.+\/=]{8,512}$/;

var FINDING_CATALOG = {
  'aws-keys': {
    id: 'aws-keys',
    categoria: 'Cloud credentials',
    cwe: ['CWE-798', 'CWE-200'],
    vrt: 'Sensitive Data Exposure > Hardcoded Credentials',
    prioridad: 'P1',
    impacto: 'A valid AWS key allows access to account resources according to the permissions of its role.',
    pasos: [
      'Confirm that the key appears in a public resource and is not an example value.',
      'Locate the associated secret access key (it is usually near the key in the same file).',
      'Validate the identity with a read-only call and stop there.',
      'Report it and recommend immediate rotation of the key.'
    ],
    comandos: [
      {
        titulo: 'Identity associated with the key',
        plantilla: 'AWS_ACCESS_KEY_ID="{{VALOR}}" AWS_SECRET_ACCESS_KEY="<SECRET>" aws sts get-caller-identity',
        nota: 'Requires the key pair; replace <SECRET> with the secret access key found.'
      }
    ],
    referencias: [
      { label: 'AWS: rotate access keys', url: 'https://docs.aws.amazon.com/IAM/latest/UserGuide/id-credentials-access-keys-update.html' },
      { label: 'CWE-798', url: 'https://cwe.mitre.org/data/definitions/798.html' }
    ],
    valorSeguro: /^(AKIA|ASIA)[0-9A-Z]{16}$/,
    porPatron: {
      'AWS Secret Access Key': {
        titulo: 'Identity associated with the secret access key',
        plantilla: 'AWS_ACCESS_KEY_ID="<ACCESS_KEY>" AWS_SECRET_ACCESS_KEY="<SECRET>" aws sts get-caller-identity',
        nota: 'Replace <ACCESS_KEY> with the associated Access Key ID and <SECRET> with the secret access key found.'
      },
      'AWS Session Token': {
        titulo: 'Identity associated with the session token',
        plantilla: 'AWS_ACCESS_KEY_ID="<ACCESS_KEY>" AWS_SECRET_ACCESS_KEY="<SECRET>" AWS_SESSION_TOKEN="<SESSION_TOKEN>" aws sts get-caller-identity',
        nota: 'Requires all three temporary credentials (ASIA...); session tokens expire.'
      }
    }
  },
  'google-api-key': {
    id: 'google-api-key',
    categoria: 'Google API keys',
    cwe: ['CWE-200', 'CWE-798'],
    vrt: 'Sensitive Data Exposure > Disclosure of Secrets > For Internal Asset',
    prioridad: 'P4',
    impacto: 'An exposed Google API key (AIza...) is not reportable on its own: Google treats it as a project identifier. It only has demonstrable impact if the key is unrestricted and allows use of a sensitive or billable service.',
    pasos: [
      'Note: an exposed AIza key is not reportable without demonstrable impact; first show that the key works and which service it allows.',
      'Check whether the key is restricted (referrer, IP, API) by testing a harmless service such as Static Maps.',
      'If it returns 200 from outside the authorized origin, the key has no effective restriction; document the service and the possible abuse (cost, data).',
      'Do not generate bulk traffic or test services that read or modify third-party data.',
      'Report with evidence of the affected service and recommend restricting the key.'
    ],
    comandos: [
      {
        titulo: 'Test the key against Static Maps (headers only)',
        plantilla: 'curl -sI "https://maps.googleapis.com/maps/api/staticmap?center=Berkeley,CA&zoom=14&size=400x400&key={{VALOR}}"',
        nota: 'A 200 response indicates that the key works for Static Maps; 403 suggests a restriction or a disabled API. If the server does not support HEAD, open the URL in the browser. It may generate cost for the owner.'
      }
    ],
    referencias: [
      { label: 'Google Maps Static API: request and parameters', url: 'https://developers.google.com/maps/documentation/maps-static/start' },
      { label: 'Google Cloud: restrict API keys', url: 'https://docs.cloud.google.com/docs/authentication/api-keys' },
      { label: 'CWE-200', url: 'https://cwe.mitre.org/data/definitions/200.html' }
    ],
    valorSeguro: /^AIza[0-9A-Za-z_-]{35}$/
  },
  'gcp-service-account': {
    id: 'gcp-service-account',
    categoria: 'Cloud credentials',
    cwe: ['CWE-798', 'CWE-200'],
    vrt: 'Sensitive Data Exposure > Hardcoded Credentials',
    prioridad: 'P1',
    impacto: 'A GCP service account file with a private key allows authenticating as that account with whatever IAM permissions it has.',
    pasos: [
      'Confirm that the JSON contains "private_key", "client_email" and "project_id" and that it is not an example value.',
      'Do not use the key to authenticate beyond the minimum needed to prove validity, and only if the scope allows it.',
      'Record client_email and project_id as evidence; if the private_key_id is identified, include it in the report.',
      'Recommend deleting and rotating the service account key and reviewing its permissions.'
    ],
    comandos: [],
    referencias: [
      { label: 'Google Cloud: best practices for service account keys', url: 'https://docs.cloud.google.com/iam/docs/best-practices-for-managing-service-account-keys' },
      { label: 'CWE-798', url: 'https://cwe.mitre.org/data/definitions/798.html' }
    ]
  },
  'azure': {
    id: 'azure',
    categoria: 'Cloud credentials',
    cwe: ['CWE-798', 'CWE-200'],
    vrt: 'Sensitive Data Exposure > Hardcoded Credentials',
    prioridad: 'P2',
    impacto: 'A storage account key or a SAS token grants access to the account data according to its scope; tenant and subscription IDs are useful identifiers for reconnaissance but are not secrets on their own.',
    pasos: [
      'Identify the type: account key or connection string (full access), SAS token (scoped access with expiration) or identifiers only.',
      'For a SAS token, review the parameters: sp (permissions), se (expiry), sr (resource) and spr/sip (protocol, IP).',
      'If the scope authorizes it, validate with a minimal read (for example listing a container) using Azure Storage Explorer or az CLI, without downloading or modifying data.',
      'Tenant and subscription IDs are not reportable on their own; document them only if they are combined with a credential.',
      'Recommend regenerating the keys (this invalidates SAS tokens signed with them) and preferring user delegation SAS.'
    ],
    comandos: [],
    porPatron: {
      'Azure Tenant ID': {
        titulo: 'Confirm that the tenant exists (public OpenID document)',
        plantilla: 'curl -s https://login.microsoftonline.com/<TENANT_ID>/v2.0/.well-known/openid-configuration',
        nota: 'Public, unauthenticated endpoint; replace <TENANT_ID> with the GUID found. It only confirms that the tenant exists.'
      }
    },
    referencias: [
      { label: 'Microsoft Learn: manage storage account access keys', url: 'https://learn.microsoft.com/en-us/azure/storage/common/storage-account-keys-manage' },
      { label: 'Microsoft Learn: OpenID Connect configuration document', url: 'https://learn.microsoft.com/en-us/entra/identity-platform/v2-protocols-oidc' },
      { label: 'CWE-798', url: 'https://cwe.mitre.org/data/definitions/798.html' }
    ]
  },
  'firebase': {
    id: 'firebase',
    categoria: 'Firebase configuration',
    cwe: ['CWE-284', 'CWE-200'],
    vrt: 'Server Security Misconfiguration > Misconfigured Cloud Storage',
    prioridad: 'P2',
    impacto: 'If the Realtime Database rules allow public reads, anyone can read its contents; the Firebase config on its own (apiKey, projectId) is public by design.',
    pasos: [
      'Extract the project name or the databaseURL from the configuration or from the URL found.',
      'Request only the top-level keys (shallow) of the root node; a response with data indicates public read access.',
      'If it responds "Permission denied" the rules are closed and there is no finding.',
      'Do not read or download user data; document the key structure as evidence.',
      'Recommend security rules that require authentication.'
    ],
    comandos: [
      {
        titulo: 'Read top-level keys of the Realtime Database',
        plantilla: 'curl -s "{{VALOR}}/.json?shallow=true"',
        nota: 'Unauthenticated GET; shallow returns only the keys. If there is data, the database is public.'
      }
    ],
    porPatron: {
      'Firebase Config': {
        titulo: 'Read top-level keys of the Realtime Database',
        plantilla: 'curl -s "https://<PROYECTO>.firebaseio.com/.json?shallow=true"',
        nota: 'Replace <PROYECTO> with the databaseURL/projectId from the config. Databases created since 2020 may use another domain (firebasedatabase.app).'
      }
    },
    referencias: [
      { label: 'Firebase: read data with the REST API', url: 'https://firebase.google.com/docs/database/rest/retrieve-data' },
      { label: 'Firebase: security rules', url: 'https://firebase.google.com/docs/rules/basics' },
      { label: 'CWE-284', url: 'https://cwe.mitre.org/data/definitions/284.html' }
    ],
    valorSeguro: /^https?:\/\/[a-z0-9][a-z0-9-]{2,63}\.firebaseio\.com$/
  },
  'cloudflare': {
    id: 'cloudflare',
    categoria: 'Cloud credentials',
    cwe: ['CWE-798', 'CWE-200'],
    vrt: 'Sensitive Data Exposure > Hardcoded Credentials',
    prioridad: 'P2',
    impacto: 'A Cloudflare Global API Key grants access to the account; zone and account IDs are non-secret identifiers but are useful for reconnaissance; a CF-Origin-Auth secret may allow bypassing origin protection.',
    pasos: [
      'Identify the type: API key/token, zone or account ID (identifiers) or origin authentication secret.',
      'A Global API Key also requires the account email; if it is not available it cannot be validated.',
      'Validate with a read call (list zones) and stop there; do not change DNS, rules or configuration.',
      'Zone or account IDs are not reportable on their own.',
      'Recommend rotating the key and using API tokens with minimal permissions.'
    ],
    comandos: [],
    porPatron: {
      'Cloudflare API Key': {
        titulo: 'List zones with the Global API Key (read-only)',
        plantilla: 'curl -s https://api.cloudflare.com/client/v4/zones -H "X-Auth-Email: <EMAIL>" -H "X-Auth-Key: <KEY>"',
        nota: 'Replace <EMAIL> and <KEY>. If it is an API token instead, use the header "Authorization: Bearer <KEY>" against /user/tokens/verify.'
      }
    },
    referencias: [
      { label: 'Cloudflare: verify an API token', url: 'https://developers.cloudflare.com/api/resources/user/subresources/tokens/methods/verify/' },
      { label: 'Cloudflare: Global API key and API tokens', url: 'https://developers.cloudflare.com/fundamentals/api/get-started/keys/' },
      { label: 'Cloudflare: make API calls', url: 'https://developers.cloudflare.com/fundamentals/api/how-to/make-api-calls/' }
    ]
  },
  'private-key': {
    id: 'private-key',
    categoria: 'Cryptographic keys',
    cwe: ['CWE-321', 'CWE-798'],
    vrt: 'Sensitive Data Exposure > Disclosure of Secrets',
    prioridad: 'P1',
    impacto: 'An exposed private key allows impersonating the server or service (TLS, SSH, signing) and decrypting traffic or signing on its behalf.',
    pasos: [
      'Confirm that the PEM block is complete (BEGIN and END) and is not an example or documentation text.',
      'Save the key to a local file with restricted permissions; do not upload it or use it against the system.',
      'Locally, with openssl, check that it is valid and obtain its fingerprint or public key (for example openssl pkey -in file -pubout) without connecting to any server.',
      'If there is an associated certificate, compare the public keys to find out which service it compromises.',
      'Report without including the full key and recommend revoking and rotating it.'
    ],
    comandos: [],
    referencias: [
      { label: 'OpenSSL: pkey', url: 'https://docs.openssl.org/master/man1/openssl-pkey/' },
      { label: 'CWE-321', url: 'https://cwe.mitre.org/data/definitions/321.html' }
    ]
  },
  'database-uri': {
    id: 'database-uri',
    categoria: 'Cloud credentials',
    cwe: ['CWE-798', 'CWE-312'],
    vrt: 'Sensitive Data Exposure > Hardcoded Credentials',
    prioridad: 'P1',
    impacto: 'A database URI with a username and password may give direct access to the data if the service is reachable.',
    pasos: [
      'Check whether the URI includes a real username, password and host (not localhost or example values).',
      'Do not connect to the database without explicit authorization from the program or the client.',
      'Only check passively whether the host is public (DNS resolution, IP range) without opening connections to the service.',
      'Report with the URI redacted (hide the password) and recommend rotating the credential and restricting network access.'
    ],
    comandos: [],
    referencias: [
      { label: 'OWASP: Testing for Weak Credentials', url: 'https://owasp.org/www-project-web-security-testing-guide/' },
      { label: 'CWE-798', url: 'https://cwe.mitre.org/data/definitions/798.html' }
    ]
  },
  'url-credentials': {
    id: 'url-credentials',
    categoria: 'Credentials in URL',
    cwe: ['CWE-522', 'CWE-798'],
    vrt: 'Sensitive Data Exposure > Hardcoded Credentials',
    prioridad: 'P2',
    impacto: 'A URL with an embedded username and password exposes credentials that may be used to authenticate to the service it points to.',
    pasos: [
      'Identify the service the URL points to and verify that it is not an example value.',
      'Do not authenticate against the service without explicit authorization from the program or the client.',
      'Assess the impact according to the type of service (repository, database, panel, API).',
      'Report with the credential redacted and recommend rotating it and not embedding credentials in URLs.'
    ],
    comandos: [],
    referencias: [
      { label: 'RFC 3986: section 3.2.1 (userinfo)', url: 'https://www.rfc-editor.org/rfc/rfc3986#section-3.2.1' },
      { label: 'CWE-522', url: 'https://cwe.mitre.org/data/definitions/522.html' }
    ]
  },
  'jwt': {
    id: 'jwt',
    categoria: 'Session tokens',
    cwe: ['CWE-522', 'CWE-200'],
    vrt: 'Sensitive Data Exposure > Token Leakage',
    prioridad: 'P3',
    impacto: 'An exposed JWT may reveal internal claims and, if it has not expired, allow impersonating the user.',
    pasos: [
      'Decode the token offline and review the claims (exp, iss, sub, roles).',
      'Check whether it has already expired (exp claim).',
      'Report with evidence of the decoded content.'
    ],
    comandos: [
      {
        titulo: 'Decode payload (offline)',
        plantilla: 'echo {{VALOR}} | cut -d. -f2 | tr "_-" "/+" | base64 -d',
        nota: 'No network traffic. tr converts base64url to base64; if base64 complains about padding, append "=" or "==" to the end of the segment.'
      }
    ],
    referencias: [
      { label: 'RFC 7519 (JWT)', url: 'https://www.rfc-editor.org/rfc/rfc7519' },
      { label: 'CWE-522', url: 'https://cwe.mitre.org/data/definitions/522.html' }
    ],
    valorSeguro: /^eyJ[A-Za-z0-9_-]{1,2000}\.[A-Za-z0-9_-]{1,2000}\.[A-Za-z0-9_-]{0,2000}$/
  },
  'saas-token': {
    id: 'saas-token',
    categoria: 'SaaS service tokens',
    cwe: ['CWE-798', 'CWE-200'],
    vrt: 'Sensitive Data Exposure > Disclosure of Secrets > For Publicly Accessible Asset',
    prioridad: 'P2',
    impacto: 'A valid API token from a SaaS provider grants access to the account or project of the owner according to its permissions (data, costs, sending messages, deployments). The priority is an estimate: it depends on the provider and the actual permissions of the token.',
    pasos: [
      'Identify the provider by the token prefix and confirm that it is not an example or documentation value.',
      'Validate with ONE read-only identity call to the official provider endpoint and stop there.',
      'Do not list or download data, do not create or modify resources, do not send messages or generate cost.',
      'Record the token type, the permissions revealed by the response and the affected account; report with the token redacted.',
      'Recommend revoking and rotating the token and using minimal permissions and IP or scope restrictions when the provider allows it.'
    ],
    comandos: [],
    valorSeguro: /^[A-Za-z0-9][A-Za-z0-9_.-]{7,511}$/,
    porPatron: {
      'GitHub Token': { titulo: 'Token identity on GitHub', plantilla: 'curl -s https://api.github.com/user -H "Authorization: Bearer {{VALOR}}"', nota: 'GET /user returns the user who owns the token; the response headers indicate the scopes (curl -sI).', valorSeguro: /^(ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36,255}$/ },
      'GitHub Token (HTML)': { titulo: 'Token identity on GitHub', plantilla: 'curl -s https://api.github.com/user -H "Authorization: Bearer {{VALOR}}"', nota: 'GET /user returns the user who owns the token.', valorSeguro: /^(ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36,255}$/ },
      'GitHub OAuth Token': { titulo: 'Token identity on GitHub', plantilla: 'curl -s https://api.github.com/user -H "Authorization: Bearer {{VALOR}}"', nota: 'GET /user returns the user who authorized the OAuth app.', valorSeguro: /^(ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36,255}$/ },
      'GitHub App Token': { titulo: 'Token identity on GitHub', plantilla: 'curl -s https://api.github.com/user -H "Authorization: Bearer {{VALOR}}"', nota: 'A GitHub App installation token (ghs_) may return 403 on /user; in that case try GET https://api.github.com/installation/repositories.', valorSeguro: /^(ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36,255}$/ },
      'GitHub Fine-Grained Token': { titulo: 'Token identity on GitHub', plantilla: 'curl -s https://api.github.com/user -H "Authorization: Bearer {{VALOR}}"', nota: 'GET /user returns the user who owns the token.', valorSeguro: /^github_pat_[A-Za-z0-9_]{22,255}$/ },
      'GitLab Token': { titulo: 'Token identity on GitLab', plantilla: 'curl -s "https://gitlab.com/api/v4/user" -H "PRIVATE-TOKEN: {{VALOR}}"', nota: 'For a self-managed instance replace gitlab.com with the host where the token was found.', valorSeguro: /^glpat-[A-Za-z0-9_-]{20,255}$/ },
      'Stripe Secret Key': { titulo: 'Stripe account balance (read)', plantilla: 'curl -s https://api.stripe.com/v1/balance -u "{{VALOR}}:"', nota: 'GET /v1/balance only reads the balance. A test key (sk_test_) is not an impactful finding.', valorSeguro: /^(sk|rk)_(live|test)_[A-Za-z0-9]{16,255}$/ },
      'Stripe Secret Key (HTML)': { titulo: 'Stripe account balance (read)', plantilla: 'curl -s https://api.stripe.com/v1/balance -u "{{VALOR}}:"', nota: 'GET /v1/balance only reads the balance.', valorSeguro: /^(sk|rk)_(live|test)_[A-Za-z0-9]{16,255}$/ },
      'Stripe Restricted Key': { titulo: 'Stripe account balance (read)', plantilla: 'curl -s https://api.stripe.com/v1/balance -u "{{VALOR}}:"', nota: 'A restricted key (rk_) may lack the balance permission and return 403: that does not invalidate it; it reflects its permissions.', valorSeguro: /^(sk|rk)_(live|test)_[A-Za-z0-9]{16,255}$/ },
      'Twilio SID': { titulo: 'Twilio account (read)', plantilla: 'curl -s -u "{{VALOR}}:<AUTH_TOKEN>" "https://api.twilio.com/2010-04-01/Accounts/{{VALOR}}.json"', nota: 'The Account SID on its own is not secret; the Auth Token is also needed (replace <AUTH_TOKEN>).', valorSeguro: /^AC[a-f0-9]{32}$/ },
      'Twilio Auth Token': { titulo: 'Twilio account (read)', plantilla: 'curl -s -u "<ACCOUNT_SID>:<AUTH_TOKEN>" "https://api.twilio.com/2010-04-01/Accounts/<ACCOUNT_SID>.json"', nota: 'Replace <ACCOUNT_SID> (AC...) and <AUTH_TOKEN> with the values found.' },
      'SendGrid API Key': { titulo: 'SendGrid API key permissions (scopes)', plantilla: 'curl -s https://api.sendgrid.com/v3/scopes -H "Authorization: Bearer {{VALOR}}"', nota: 'Only lists the scopes of the key itself; it does not send email.', valorSeguro: /^SG\.[A-Za-z0-9]{22}\.[A-Za-z0-9_-]{43}$/ },
      'Mailgun API Key': { titulo: 'Mailgun account domains (read)', plantilla: 'curl -s -u "api:{{VALOR}}" "https://api.mailgun.net/v4/domains"', nota: 'Literal username "api". For accounts in the EU region use api.eu.mailgun.net.', valorSeguro: /^key-[0-9a-z]{32,128}$/ },
      'DigitalOcean Token': { titulo: 'DigitalOcean account (read)', plantilla: 'curl -s https://api.digitalocean.com/v2/account -H "Authorization: Bearer {{VALOR}}"', nota: 'Requires the account:read scope; a 403 does not invalidate the token.', valorSeguro: /^do[por]_v1_[A-Za-z0-9_-]{48,255}$/ },
      'Netlify Token': { titulo: 'Current user on Netlify', plantilla: 'curl -s https://api.netlify.com/api/v1/user -H "Authorization: Bearer {{VALOR}}"', nota: 'Returns the profile of the token owner.', valorSeguro: /^nfp_[A-Za-z0-9]{36,255}$/ },
      'Heroku API Key': { titulo: 'Heroku account (read)', plantilla: 'curl -s https://api.heroku.com/account -H "Accept: application/vnd.heroku+json; version=3" -H "Authorization: Bearer <TOKEN>"', nota: 'The finding includes context (the variable name), so the token goes in as the <TOKEN> placeholder.' },
      'Vercel Token': { titulo: 'Current user on Vercel', plantilla: 'curl -s https://api.vercel.com/v2/user -H "Authorization: Bearer <TOKEN>"', nota: 'The finding includes context, so the token goes in as the <TOKEN> placeholder.' },
      'HashiCorp Vault Token': { titulo: 'Information about the token itself in Vault', plantilla: 'curl -s "https://<VAULT_HOST>/v1/auth/token/lookup-self" -H "X-Vault-Token: {{VALOR}}"', nota: 'Replace <VAULT_HOST> with the Vault host (often with :8200) seen next to the token. lookup-self only queries the token itself.', valorSeguro: /^s\.[A-Za-z0-9]{24}$/ },
      'Datadog API Key': { titulo: 'Validate the Datadog API key', plantilla: 'curl -s "https://api.datadoghq.com/api/v1/validate" -H "DD-API-KEY: <API_KEY>"', nota: 'Returns 200 if the key is valid and 403 if not. Other regions use api.datadoghq.eu, api.us3.datadoghq.com, etc. The token goes in as the <API_KEY> placeholder.' },
      'Anthropic API Key': { titulo: 'List available models (read)', plantilla: 'curl -s https://api.anthropic.com/v1/models -H "x-api-key: {{VALOR}}" -H "anthropic-version: 2023-06-01"', nota: 'Does not generate inference tokens. An admin key (sk-ant-admin01) may not have access to /v1/models.', valorSeguro: /^sk-ant-(api03|admin01)-[A-Za-z0-9_-]{85,255}$/ },
      'OpenAI Project Key': { titulo: 'List available models (read)', plantilla: 'curl -s https://api.openai.com/v1/models -H "Authorization: Bearer {{VALOR}}"', nota: 'Does not generate inference tokens or cost.', valorSeguro: /^sk-proj-[A-Za-z0-9_-]{50,255}$/ },
      'Airtable API Key': { titulo: 'Token identity on Airtable', plantilla: 'curl -s https://api.airtable.com/v0/meta/whoami -H "Authorization: Bearer {{VALOR}}"', nota: 'Does not require scopes and only returns the user id.', valorSeguro: /^pat[A-Za-z0-9]{14}\.[A-Za-z0-9]{64}$/ }
    },
    referencias: [
      { label: 'GitHub: get the authenticated user', url: 'https://docs.github.com/en/rest/users/users#get-the-authenticated-user' },
      { label: 'GitLab: REST API authentication', url: 'https://docs.gitlab.com/api/rest/authentication/' },
      { label: 'Stripe: retrieve the balance', url: 'https://docs.stripe.com/api/balance/balance_retrieve' },
      { label: 'SendGrid: scopes of the current key', url: 'https://www.twilio.com/docs/sendgrid/api-reference/api-key-permissions/retrieve-a-list-of-scopes-for-which-this-user-has-access' },
      { label: 'Twilio: account (REST API)', url: 'https://www.twilio.com/docs/iam/api/account' },
      { label: 'Mailgun: authentication and domains', url: 'https://documentation.mailgun.com/docs/mailgun/api-reference/authentication' },
      { label: 'DigitalOcean: account information', url: 'https://docs.digitalocean.com/reference/api/reference/account/' },
      { label: 'Netlify: API (getCurrentUser)', url: 'https://open-api.netlify.com/' },
      { label: 'Heroku: Platform API (GET /account)', url: 'https://devcenter.heroku.com/articles/platform-api-reference' },
      { label: 'Vercel: get the user', url: 'https://vercel.com/docs/rest-api/reference/endpoints/user/get-the-user' },
      { label: 'Vault: token lookup-self', url: 'https://developer.hashicorp.com/vault/api-docs/auth/token' },
      { label: 'Datadog: validate API key', url: 'https://docs.datadoghq.com/api/latest/authentication/validate-api-key/' },
      { label: 'Anthropic: list models', url: 'https://platform.claude.com/docs/en/api/models-list' },
      { label: 'OpenAI: list models', url: 'https://developers.openai.com/api/reference/resources/models/methods/list' },
      { label: 'Airtable: whoami', url: 'https://airtable.com/developers/web/api/get-user-id-scopes' },
      { label: 'CWE-798', url: 'https://cwe.mitre.org/data/definitions/798.html' }
    ]
  },
  'webhook': {
    id: 'webhook',
    categoria: 'Exposed webhooks',
    cwe: ['CWE-200', 'CWE-522'],
    vrt: 'Sensitive Data Exposure > Disclosure of Secrets > For Publicly Accessible Asset',
    prioridad: 'P3',
    impacto: 'Anyone who knows the URL of an incoming webhook can post messages to the channel of the owner (impersonation, internal phishing). The priority is an estimate.',
    pasos: [
      'Identify the service by its domain (Slack, Discord, Microsoft Teams or other) and verify that it is not an example value.',
      'Do NOT send test messages to the webhook: any POST publishes content in the channel of the victim. If the program requires demonstrating write access, request explicit authorization and send a single harmless, clearly identified message.',
      'Slack and Microsoft Teams: there is no documented read-only query to validate the webhook; validation is limited to analyzing the URL format and its context.',
      'Discord: a GET on the URL returns the webhook metadata (name, channel, server) without sending anything.',
      'Report with the URL redacted and recommend revoking and regenerating the webhook.'
    ],
    comandos: [],
    porPatron: {
      'Discord Webhook': {
        titulo: 'Discord webhook metadata (GET, does not post)',
        plantilla: 'curl -s "https://discord.com/api/webhooks/<ID>/<TOKEN>"',
        nota: 'Replace <ID> and <TOKEN> with the last two parts of the URL. It is a GET: it returns the webhook object and does not send any message.'
      }
    },
    referencias: [
      { label: 'Discord: Webhook resource (Get Webhook with Token)', url: 'https://docs.discord.com/developers/resources/webhook' },
      { label: 'CWE-200', url: 'https://cwe.mitre.org/data/definitions/200.html' }
    ]
  },
  'bearer-token': {
    id: 'bearer-token',
    categoria: 'Authorization tokens',
    cwe: ['CWE-522', 'CWE-798'],
    vrt: 'Sensitive Data Exposure > Token Leakage',
    prioridad: 'P3',
    impacto: 'A Bearer token, access token or API key in a URL may allow acting against the API where it appears while it remains valid; keys in the query string also end up in logs and referers.',
    pasos: [
      'Locate the endpoint and host where the token appears (the finding URL) and check that it is not an example value.',
      'Decode the token if it is a JWT (claims and expiration) before sending it anywhere.',
      'Test only against that same host and with a read request (HEAD/GET) to a harmless endpoint, comparing the response with and without the token.',
      'Do not access data of other users or use the token against other hosts.',
      'Report with the token redacted and recommend rotating it, shortening its lifetime and not placing it in URLs.'
    ],
    comandos: [
      {
        titulo: 'Endpoint headers without the token (HEAD only)',
        plantilla: 'curl -s -I "https://<HOST>/<RUTA>"',
        nota: 'Replace <HOST> and <RUTA> with the endpoint where the finding appears; the finding URL is not interpolated.'
      },
      {
        titulo: 'Headers of the same endpoint with the token (HEAD only)',
        plantilla: 'curl -s -I "https://<HOST>/<RUTA>" -H "Authorization: Bearer <TOKEN>"',
        nota: 'If the response changes (for example 401 to 200) the token is valid. Replace <TOKEN> with the value found.'
      }
    ],
    referencias: [
      { label: 'RFC 6750 (Bearer Token Usage)', url: 'https://www.rfc-editor.org/rfc/rfc6750' },
      { label: 'CWE-522', url: 'https://cwe.mitre.org/data/definitions/522.html' }
    ]
  },
  'secret-generic': {
    id: 'secret-generic',
    categoria: 'Generic secrets in code',
    cwe: ['CWE-798', 'CWE-259'],
    vrt: 'Sensitive Data Exposure > Disclosure of Secrets > For Internal Asset',
    prioridad: 'P3',
    impacto: 'A secret or password in client code may be a real credential or an example value; its impact depends on which service it grants access to. The priority is an estimate.',
    pasos: [
      'Open the finding context and decide whether it is a real value, a placeholder (changeme, xxx, example) or a field name with no value.',
      'Identify which service it belongs to (API, panel, database) from the nearby code and the associated URLs.',
      'Manual review: do not test the credential against the service without explicit authorization from the program.',
      'If the service has a specific validation sheet (SaaS token, JWT, URL with credentials), follow those steps.',
      'Report with the value redacted, the file and the line, and recommend rotating it and moving it to the server.'
    ],
    comandos: [],
    referencias: [
      { label: 'CWE-798', url: 'https://cwe.mitre.org/data/definitions/798.html' },
      { label: 'OWASP: secrets management', url: 'https://cheatsheetseries.owasp.org/cheatsheets/Secrets_Management_Cheat_Sheet.html' }
    ]
  },
  'file-exposure': {
    id: 'file-exposure',
    categoria: 'Exposed files and panels',
    cwe: ['CWE-538', 'CWE-200'],
    vrt: 'Server Security Misconfiguration > Exposed Portal / Sensitive Data Exposure > Disclosure of Secrets',
    prioridad: 'P3',
    impacto: 'A publicly exposed file, repository, panel, specification or trace may reveal credentials, source code, internal paths or the API structure. The priority is an estimate and depends on what the resource contains (a .env or .git with real secrets is P1/P2).',
    pasos: [
      'Open the finding URL in the browser and confirm that it returns 200 and that the content is real (not a custom 404 page or a redirect to login).',
      'Check the status code and Content-Type with HEAD (curl -s -I) without downloading the full body.',
      'Read only the minimum needed to prove the exposure; do not download the full repository or dump data, and do not use credentials found against other services.',
      'If the resource contains secrets, apply the validation sheet for that secret type (without testing them without authorization).',
      'Report with the exact URL, the response code and a screenshot with sensitive values redacted; recommend removing the resource from the web server or restricting access.'
    ],
    comandos: [
      {
        titulo: 'Resource headers (HEAD only)',
        plantilla: 'curl -s -I "https://<HOST>/<RUTA>"',
        nota: 'Replace <HOST> and <RUTA> with the finding URL; the finding content is not interpolated because it comes from the analyzed site.'
      }
    ],
    referencias: [
      { label: 'OWASP WSTG: old, backup and unreferenced files', url: 'https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/02-Configuration_and_Deployment_Management_Testing/04-Review_Old_Backup_and_Unreferenced_Files_for_Sensitive_Information' },
      { label: 'CWE-538', url: 'https://cwe.mitre.org/data/definitions/538.html' },
      { label: 'CWE-200', url: 'https://cwe.mitre.org/data/definitions/200.html' }
    ]
  },
  'client-logic': {
    id: 'client-logic',
    categoria: 'Client-side logic',
    cwe: ['CWE-79', 'CWE-602'],
    vrt: 'Cross-Site Scripting (XSS) / Broken Authentication and Session Management (depending on the case)',
    prioridad: 'P4',
    impacto: 'Client code patterns (eval, innerHTML, postMessage without origin check, prototype pollution, roles or session decided in the browser) are indicators: they are only a vulnerability if attacker-controllable data reaches the sink. The priority is an estimate and goes up if exploitation is demonstrated.',
    pasos: [
      'Open the file and line of the finding and read the surrounding code: identify the data source (URL, postMessage, storage, API response) and the sink.',
      'Determine whether the data is attacker-controllable and whether it goes through validation or encoding before reaching the sink.',
      'If there is a plausible source-to-sink chain, describe a proof of concept in prose (which input is manipulated, what happens) and validate it only in an authorized environment with a harmless payload (for example, alert with your own identifier).',
      'For role or session decisions on the client, check whether the server validates them again; client-only logic is not access control.',
      'Report with file, line, data flow and the demonstrated impact; if it cannot be demonstrated, mark it as an informational finding.'
    ],
    comandos: [],
    referencias: [
      { label: 'OWASP: DOM-based XSS prevention', url: 'https://cheatsheetseries.owasp.org/cheatsheets/DOM_based_XSS_Prevention_Cheat_Sheet.html' },
      { label: 'MDN: window.postMessage (origin security)', url: 'https://developer.mozilla.org/en-US/docs/Web/API/Window/postMessage' },
      { label: 'CWE-79', url: 'https://cwe.mitre.org/data/definitions/79.html' },
      { label: 'CWE-602', url: 'https://cwe.mitre.org/data/definitions/602.html' }
    ]
  },
  'posture': {
    id: 'posture',
    categoria: 'Header posture and version disclosure',
    cwe: ['CWE-693', 'CWE-200'],
    vrt: 'Server Security Misconfiguration > Missing Secure Headers',
    prioridad: 'P5',
    impacto: 'Missing security headers or disclosed versions weaken defense in depth and make reconnaissance easier, but on their own they are rarely a finding accepted by programs. The priority is an estimate (P5 is typical as informational).',
    pasos: [
      'Confirm the header with a HEAD request or with the browser developer tools (Network tab) on the affected page.',
      'Check whether the protection exists by other means (for example, frame-ancestors in CSP replaces X-Frame-Options).',
      'Assess whether the absence enables a concrete attack (clickjacking on a sensitive action, unmitigated XSS); without that, treat it as informational.',
      'For version disclosure, check whether that version has known CVEs that apply and are reachable; do not run exploits.',
      'Report only if the program accepts this type of finding; recommend the specific header or value.'
    ],
    comandos: [
      {
        titulo: 'Response headers (HEAD only)',
        plantilla: 'curl -s -I "https://<HOST>/"',
        nota: 'Replace <HOST> with the analyzed host and review the security headers and Server/X-Powered-By.'
      }
    ],
    referencias: [
      { label: 'OWASP Secure Headers Project', url: 'https://owasp.org/www-project-secure-headers/' },
      { label: 'MDN: Content-Security-Policy', url: 'https://developer.mozilla.org/en-US/docs/Web/HTTP/CSP' },
      { label: 'CWE-693', url: 'https://cwe.mitre.org/data/definitions/693.html' }
    ]
  },
  'recon': {
    id: 'recon',
    categoria: 'Reconnaissance',
    cwe: ['CWE-200'],
    vrt: 'Sensitive Data Exposure > Disclosure of Secrets > For Internal Asset',
    prioridad: 'P5',
    impacto: 'URLs, endpoints, internal hosts, emails and public identifiers expand the known attack surface; on their own they are usually informational. The priority and the CWE are estimates.',
    pasos: [
      'Record the data point (endpoint, host, email, IP or identifier) and the file where it appears.',
      'Decide whether it is really internal or sensitive: many client identifiers, DSNs or publishable keys are meant to be public.',
      'Use it as a starting point for in-scope testing (authentication, authorization, data exposure) and do not test hosts outside the program scope.',
      'Report only if it chains into a concrete impact; otherwise, keep it as a reconnaissance note.'
    ],
    comandos: [],
    referencias: [
      { label: 'OWASP WSTG: information gathering', url: 'https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/01-Information_Gathering/README' },
      { label: 'CWE-200', url: 'https://cwe.mitre.org/data/definitions/200.html' }
    ]
  },
  'pii': {
    id: 'pii',
    categoria: 'Exposed personal data',
    cwe: ['CWE-359', 'CWE-200'],
    vrt: 'Sensitive Data Exposure > Disclosure of Secrets > PII Leakage',
    prioridad: 'P2',
    impacto: 'A real personal identifier (for example, an SSN) in client code is a personal data leak with legal implications. Many findings are test data with a valid format; the priority is an estimate.',
    pasos: [
      'Review the context: confirm whether it is real or test data (invalid ranges such as 000, 666 or 9xx, documentation, fixtures).',
      'Do not look up, verify or use the data against any service; do not store it beyond what is needed for the report.',
      'Report with the data redacted (only the last digits), the file and the line.',
      'Recommend removing it from the public resource and assess whatever notification applies.'
    ],
    comandos: [],
    referencias: [
      { label: 'CWE-359', url: 'https://cwe.mitre.org/data/definitions/359.html' }
    ]
  },
  'xss-candidate': {
    id: 'xss-candidate',
    categoria: 'XSS hint (AI-generated)',
    cwe: ['CWE-79'],
    vrt: 'Cross-Site Scripting (XSS)',
    prioridad: 'P3',
    impacto: 'DOM-based XSS hint proposed by the AI: a user-controllable source could reach a sink that interprets HTML or JavaScript. It is an unconfirmed hypothesis; the P3 priority is an estimate and depends on the real context.',
    pasos: [
      'This is an AI hint, not a confirmed vulnerability: validate it manually before reporting.',
      'Test only on your own systems or within the authorized scope of the program.',
      'Open the finding page in the browser with the developer console open.',
      'Use the marker <MARCA> (a unique harmless string) as the value in the indicated parameter or source and check in the DOM (Elements tab) whether it is reflected and in which context.',
      'If the marker reaches a sink, test a single harmless payload that only writes <MARCA> to the console; do not use payloads that send data, make network requests or read cookies.',
      'Record the evidence (screenshot of the DOM or the console) and compare it with the expected behavior if it were fixed.'
    ],
    porSumidero: {
      'innerHTML': { pasos: [
        'Hint: the source reaches innerHTML. Test only on your own systems or within the authorized scope.',
        'Send the harmless payload as the value: <img src="data:," onerror="console.log(\'<MARCA>\')"> (URL-encoded if it goes in the URL).',
        'Open the console: if <MARCA> appears, the HTML was interpreted; if it only shows as text in the DOM, the value is escaped.',
        'Document the resulting DOM (Elements) and the console output.'
      ] },
      'outerHTML': { pasos: [
        'Hint: the source reaches outerHTML. Test only on your own systems or within the authorized scope.',
        'Send the harmless payload as the value: <img src="data:," onerror="console.log(\'<MARCA>\')">.',
        'Check in the console whether <MARCA> appears and inspect the replaced node in Elements.',
        'Document the resulting DOM and the console output.'
      ] },
      'document.write': { pasos: [
        'Hint: the source reaches document.write. Test only on your own systems or within the authorized scope.',
        'Send the harmless payload as the value: <script>console.log("<MARCA>")</script>.',
        'Reload the page with the value and check in the console whether <MARCA> appears.',
        'Document the resulting DOM and the console output.'
      ] },
      'insertAdjacentHTML': { pasos: [
        'Hint: the source reaches insertAdjacentHTML. Test only on your own systems or within the authorized scope.',
        'Send the harmless payload as the value: <img src="data:," onerror="console.log(\'<MARCA>\')">.',
        'Check in the console whether <MARCA> appears and inspect the inserted node in Elements.',
        'Document the resulting DOM and the console output.'
      ] },
      'jquery-html': { pasos: [
        'Hint: the source reaches a jQuery html()/append() method. Test only on your own systems or within the authorized scope.',
        'Send the harmless payload as the value: <img src="data:," onerror="console.log(\'<MARCA>\')">.',
        'Check in the console whether <MARCA> appears; jQuery may execute inserted scripts, but the onerror payload is enough to validate.',
        'Document the resulting DOM and the console output.'
      ] },
      'eval/Function': { pasos: [
        'Hint: the source reaches eval or new Function. Test only on your own systems or within the authorized scope.',
        'Send the harmless payload as the value: console.log("<MARCA>") (adjust the closing quotes or parentheses to the context observed in the code).',
        'Check in the console whether <MARCA> appears; if there is a syntax error, the value reaches the sink but the context requires a different closing sequence.',
        'Document the code that receives the value and the console output.'
      ] },
      'setTimeout-string': { pasos: [
        'Hint: the source reaches setTimeout/setInterval as a string. Test only on your own systems or within the authorized scope.',
        'Send the harmless payload as the value: console.log("<MARCA>") (adjust it to the context observed in the code).',
        'Wait for the timer delay and check in the console whether <MARCA> appears.',
        'Document the code that receives the value and the console output.'
      ] },
      'dangerouslySetInnerHTML': { pasos: [
        'Hint: the source reaches dangerouslySetInnerHTML (React). Test only on your own systems or within the authorized scope.',
        'Send the harmless payload as the value: <img src="data:," onerror="console.log(\'<MARCA>\')">.',
        'Check in the console whether <MARCA> appears and inspect the rendered node in Elements.',
        'Document the resulting DOM and the console output.'
      ] },
      'href/src-javascript': { pasos: [
        'Hint: the source reaches an href or src attribute. Test only on your own systems or within the authorized scope.',
        'Send the harmless payload as the value: javascript:console.log("<MARCA>").',
        'Inspect in Elements whether the attribute keeps the javascript: scheme and click the link; check whether <MARCA> appears in the console.',
        'Document the resulting attribute and the console output.'
      ] },
      'srcdoc': { pasos: [
        'Hint: the source reaches the srcdoc attribute of an iframe. Test only on your own systems or within the authorized scope.',
        'Send the harmless payload as the value: <img src="data:," onerror="console.log(\'<MARCA>\')">.',
        'Check in the console (iframe context) whether <MARCA> appears and inspect the iframe in Elements.',
        'Document the resulting DOM and the console output.'
      ] },
      'otra': { pasos: [
        'Hint: the sink is not cataloged. Test only on your own systems or within the authorized scope.',
        'Locate in the code how the source reaches the sink and what context it has (HTML, attribute, JavaScript).',
        'Send the marker <MARCA> as the value and check in Elements where it appears; then use a harmless payload suited to the context that only writes <MARCA> to the console.',
        'Document the resulting DOM and the console output.'
      ] }
    },
    comandos: [
      {
        titulo: 'Check whether the marker is reflected in the server response (read-only)',
        plantilla: 'curl -s "https://<HOST>/<RUTA>?{{PARAM}}=<MARCA>"',
        nota: 'Replace <HOST>, <RUTA> and <MARCA> by hand. It only detects server-side reflection; DOM sinks are validated in the browser.'
      }
    ],
    evidencia: [
      'Exact URL tested (complete, with parameters or fragment).',
      'Parameter or source and the exact value used.',
      'Browser and version.',
      'Numbered steps to reproduce.',
      'Observed result: screenshot of the DOM (Elements) or the console.',
      'Expected result if it were fixed (the value is shown as text and is not interpreted).',
      'Test date and test account used (if applicable).'
    ],
    referencias: [
      { label: 'OWASP: DOM based XSS Prevention Cheat Sheet', url: 'https://cheatsheetseries.owasp.org/cheatsheets/DOM_based_XSS_Prevention_Cheat_Sheet.html' },
      { label: 'PortSwigger: DOM-based XSS', url: 'https://portswigger.net/web-security/cross-site-scripting/dom-based' },
      { label: 'CWE-79', url: 'https://cwe.mitre.org/data/definitions/79.html' }
    ]
  },
  'idor-candidate': {
    id: 'idor-candidate',
    categoria: 'IDOR hint (AI-generated)',
    cwe: ['CWE-639', 'CWE-284'],
    vrt: 'Broken Access Control (BAC) > Insecure Direct Object References (IDOR)',
    prioridad: 'P3',
    impacto: 'IDOR hint proposed by the AI: an endpoint with an object identifier might not verify that the object belongs to the user. It is an unconfirmed hypothesis; the P3 priority is an estimate and depends on the data exposed.',
    pasos: [
      'This is an AI hint, not a confirmed vulnerability: validate it manually before reporting.',
      'Test only with two accounts of your own (A and B) or authorized ones, within the program scope; never with third-party data.',
      'With account A, create or identify an object of your own and record its identifier.',
      'With account B, create or identify an object of your own and record its identifier.',
      'Request the object of B using the token of A (<TOKEN_A>) with the read-only command (GET) and compare it with the response that B, the owner, receives.',
      'If A receives the data of B (same content, not a 403/404), document the difference between both responses and stop: do not iterate over identifiers or download data in bulk.'
    ],
    comandos: [
      {
        titulo: 'Request an object of account B with the token of account A (read-only)',
        plantilla: 'curl -s -H "Authorization: Bearer <TOKEN_A>" "https://<HOST>/<RUTA>"',
        nota: 'Replace <HOST>, <RUTA> (with the identifier of the object of B) and <TOKEN_A> by hand. GET only; do not test methods that modify data.'
      }
    ],
    evidencia: [
      'Exact URL tested (host, path and object identifier).',
      'Parameter or identifier and the value used (the one of B requested from A).',
      'Browser or client and version (for example, curl version).',
      'Numbered steps to reproduce with both accounts.',
      'Observed result: response for A versus response for B (HTTP code and body, without real personal data).',
      'Expected result if it were fixed (403 or 404 for A on the object of B).',
      'Test date and test accounts used (A and B).'
    ],
    referencias: [
      { label: 'OWASP: IDOR Prevention Cheat Sheet', url: 'https://cheatsheetseries.owasp.org/cheatsheets/Insecure_Direct_Object_Reference_Prevention_Cheat_Sheet.html' },
      { label: 'CWE-639', url: 'https://cwe.mitre.org/data/definitions/639.html' },
      { label: 'CWE-284', url: 'https://cwe.mitre.org/data/definitions/284.html' }
    ]
  },
  'generico': {
    id: 'generico',
    categoria: 'General finding',
    cwe: [],
    vrt: 'Other',
    prioridad: 'P4',
    impacto: 'Manually review the finding context to determine its impact.',
    pasos: [
      'Open the finding URL and review the context.',
      'Determine whether the data is sensitive and reachable without authentication.'
    ],
    comandos: [],
    referencias: [
      { label: 'OWASP Web Security Testing Guide', url: 'https://owasp.org/www-project-web-security-testing-guide/' }
    ]
  }
};

var PATTERN_TO_FAMILY = {
  'AWS Access Key ID': 'aws-keys',
  'AWS STS Temporary Key': 'aws-keys',
  'AWS Access Key (HTML)': 'aws-keys',
  'AWS Secret Access Key': 'aws-keys',
  'AWS Session Token': 'aws-keys',
  'Google API Key': 'google-api-key',
  'Google API Key (HTML)': 'google-api-key',
  'GCP Service Account': 'gcp-service-account',
  'GCP Private Key ID': 'gcp-service-account',
  'Azure Storage Account Key': 'azure',
  'Azure Connection String': 'azure',
  'Azure SAS Token': 'azure',
  'Azure Subscription ID': 'azure',
  'Azure Tenant ID': 'azure',
  'Firebase URL': 'firebase',
  'Firebase Config': 'firebase',
  'Cloudflare API Key': 'cloudflare',
  'Cloudflare Zone ID': 'cloudflare',
  'Cloudflare Account ID': 'cloudflare',
  'CF-Origin-Auth': 'cloudflare',
  'Private Key': 'private-key',
  'Private Key (HTML)': 'private-key',
  'Database URI': 'database-uri',
  'Database URI (HTML)': 'database-uri',
  'URL with Credentials': 'url-credentials',
  'URL with Credentials (HTML)': 'url-credentials',
  'JWT Token': 'jwt',
  'JWT Token (HTML)': 'jwt',
  // Tokens SaaS (los que no tienen entrada en porPatron quedan solo con pasos)
  'GitHub Token': 'saas-token', 'GitHub Token (HTML)': 'saas-token', 'GitHub OAuth Token': 'saas-token',
  'GitHub App Token': 'saas-token', 'GitHub Fine-Grained Token': 'saas-token', 'GitLab Token': 'saas-token',
  'Stripe Secret Key': 'saas-token', 'Stripe Secret Key (HTML)': 'saas-token', 'Stripe Restricted Key': 'saas-token',
  'Twilio SID': 'saas-token', 'Twilio Auth Token': 'saas-token', 'SendGrid API Key': 'saas-token',
  'Mailgun API Key': 'saas-token', 'DigitalOcean Token': 'saas-token', 'Netlify Token': 'saas-token',
  'Heroku API Key': 'saas-token', 'Vercel Token': 'saas-token', 'HashiCorp Vault Token': 'saas-token',
  'Mapbox Token': 'saas-token', 'Mapbox Secret Token': 'saas-token', 'Datadog API Key': 'saas-token',
  'Okta API Token': 'saas-token', 'New Relic License Key': 'saas-token', 'Anthropic API Key': 'saas-token',
  'OpenAI Project Key': 'saas-token', 'HuggingFace Token': 'saas-token', 'Airtable API Key': 'saas-token',
  'Slack Token': 'saas-token',
  'Exposed API surface': 'recon',
  'Slack Webhook': 'webhook', 'Discord Webhook': 'webhook', 'Generic Webhook URL': 'webhook',
  'Bearer Token': 'bearer-token', 'Access Token': 'bearer-token', 'Authorization Header Value': 'bearer-token',
  'API Key in URL Query String': 'bearer-token', 'Bearer Token in Attribute': 'bearer-token',
  'Generic API Key': 'secret-generic', 'Client Secret': 'secret-generic', 'Secret Key': 'secret-generic',
  'Password in JS': 'secret-generic', 'Hardcoded Secret Keyword': 'secret-generic',
  'Hardcoded Users Map': 'secret-generic', 'Test/Dev Credentials': 'secret-generic',
  // secret-generic
  'GitLab Runner Token': 'secret-generic',
  'Discord Bot Token': 'secret-generic',
  'Postmark Server Token': 'secret-generic',
  'NPM Token': 'secret-generic',
  'Square Access Token': 'secret-generic',
  'PayPal Client ID/Secret': 'secret-generic',
  'Terraform Cloud Token': 'secret-generic',
  'PyPI Token': 'secret-generic',
  'Databricks Token': 'secret-generic',
  'Linear API Key': 'secret-generic',
  'Doppler Token': 'secret-generic',
  'PlanetScale Token': 'secret-generic',
  'Supabase Service Key': 'secret-generic',
  'Cloudinary URL': 'secret-generic',
  'Hardcoded TODO with Creds': 'secret-generic',
  'HTML Comment with Credential': 'secret-generic',
  'data- Attribute with Token/Key': 'secret-generic',
  'Hidden Input - Token/Key': 'secret-generic',
  'High Entropy String': 'secret-generic',
  // pii
  'US Social Security Number': 'pii',
  // file-exposure
  '.env File URL': 'file-exposure',
  'PHP Info Exposure': 'file-exposure',
  'WP User Enumeration': 'file-exposure',
  'Framework Error Leak': 'file-exposure',
  '.git Exposure': 'file-exposure',
  'Swagger/OpenAPI Path': 'file-exposure',
  'Swagger/OpenAPI Spec': 'file-exposure',
  'GraphQL Schema Exposed': 'file-exposure',
  'Source Map URL': 'file-exposure',
  'Hosting Panel Path': 'file-exposure',
  'Stack Trace Leak': 'file-exposure',
  'WP REST API Endpoint': 'file-exposure',
  'WP Revision History': 'file-exposure',
  'WP Template Path': 'file-exposure',
  'WP Author ID': 'file-exposure',
  'cPanel/WHM Link': 'file-exposure',
  'Plesk/DirectAdmin Link': 'file-exposure',
  'Link Admin/Interno': 'file-exposure',
  'Admin Path': 'file-exposure',
  'WordPress REST API Exposure': 'file-exposure',
  'Debug Mode Exposed': 'file-exposure',
  'S3 Bucket URL': 'file-exposure',
  'CI/CD Config': 'file-exposure',
  // client-logic
  'postMessage Wildcard Origin': 'client-logic',
  'Prototype Pollution': 'client-logic',
  'eval() Obfuscacion': 'client-logic',
  'eval() Codigo Dinamico': 'client-logic',
  'new Function() Codigo Dinamico': 'client-logic',
  'innerHTML Dinamico': 'client-logic',
  'innerHTML Dinamico (minificado)': 'client-logic',
  'setTimeout with String': 'client-logic',
  'document.write() Usage': 'client-logic',
  'SVG with onload': 'client-logic',
  'document.domain Assignment': 'client-logic',
  'window.open': 'client-logic',
  'Location Redirect Path': 'client-logic',
  'Client-side Auth Session': 'client-logic',
  'Hardcoded Role Assignment': 'client-logic',
  'console.log Sensitive Data': 'client-logic',
  'process.env Sensitive Var': 'client-logic',
  'Angular Prod Mode Off': 'client-logic',
  'Debug Mode Enabled': 'client-logic',
  'CORS Wildcard in Code': 'client-logic',
  'Access-Control-Allow-Origin: *': 'client-logic',
  'Next.js Hydration Data': 'client-logic',
  'Nuxt.js State Leak': 'client-logic',
  'Redux State Leak': 'client-logic',
  'Config Global window.__': 'client-logic',
  'Next.js Data Script': 'client-logic',
  'Next.js Public Env Var': 'client-logic',
  'Password Field': 'client-logic',
  'Meta CSRF Token': 'client-logic',
  'fetch() call': 'client-logic',
  'XMLHttpRequest': 'client-logic',
  // posture
  'Server Disclosure': 'posture',
  'Technology Version Disclosure': 'posture',
  'CMS Version Disclosure': 'posture',
  'Version Disclosure': 'posture',
  'WordPress Version': 'posture',
  'Missing Content-Security-Policy': 'posture',
  'Missing HSTS': 'posture',
  'Missing X-Content-Type-Options': 'posture',
  'Missing X-Frame-Options': 'posture',
  'Missing Referrer-Policy': 'posture',
  'Missing Permissions-Policy': 'posture',
  // recon
  'Stripe Publishable Key': 'recon',
  'Internal IP Address': 'recon',
  'Internal Hostname': 'recon',
  'Sentry DSN': 'recon',
  'Email Address': 'recon',
  'Internal API Endpoint': 'recon',
  'GraphQL Endpoint': 'recon',
  'WebSocket Endpoint': 'recon',
  'Base64 Data URI': 'recon',
  'API Base URL': 'recon',
  'Discovered Service URL': 'recon',
  'OAuth Client ID': 'recon',
  'JSON Web Key (JWK)': 'recon',
  'LDAP Server': 'recon',
  'Form Action': 'recon',
  'data-src/url with Endpoint': 'recon',
  'YouTube Video': 'recon',
  'Maps Embed URL': 'recon',
  'Google Form URL': 'recon',
  'WP Content Path': 'recon',
  // pistas de IA (Deep IA): ruteadas por nombre exacto en getFichaFor
  '[DIA] Posible XSS': 'xss-candidate',
  '[DIA] Posible IDOR': 'idor-candidate'
};

// Validador de solo lectura por ALLOWLIST: todo lo no listado explicitamente se rechaza.
var RO_ALLOWED_CHARS = /^[A-Za-z0-9 _.:\/=,+"|-]*$/;
var RO_AWS_ENV = { AWS_ACCESS_KEY_ID: 1, AWS_SECRET_ACCESS_KEY: 1, AWS_SESSION_TOKEN: 1, AWS_DEFAULT_REGION: 1 };
var RO_AWS_COMMANDS = { 'sts get-caller-identity': 1 };
var RO_CURL_CLUSTER = /^-[sSiIkLv]+$/;
var RO_CURL_LONG = { '--silent': 1, '--show-error': 1, '--include': 1, '--head': 1, '--location': 1, '--insecure': 1, '--verbose': 1 };
var RO_CURL_WITH_VALUE = { '-H': 1, '--header': 1, '-u': 1, '--user': 1, '--max-time': 1, '-m': 1 };
var RO_URL = /^https?:\/\/[A-Za-z0-9_.:\/=,+-]+$/;

var RO_QUOTED_URL = /"(?:https?:\/\/|PLACEHOLDER)[A-Za-z0-9_.:\/=,+&?-]+"/g;

function roSegmentOk(tokens) {
  var i = 0;
  var prog;
  while (i < tokens.length && /^[A-Za-z_][A-Za-z0-9_]*=/.test(tokens[i])) {
    if (!Object.prototype.hasOwnProperty.call(RO_AWS_ENV, tokens[i].split('=')[0])) return false;
    i++;
  }
  prog = tokens[i];
  var args = tokens.slice(i + 1);
  var hasEnv = i > 0;
  if (!prog) return false;
  if (prog === 'aws') {
    if (args.length < 2) return false;
    if (!Object.prototype.hasOwnProperty.call(RO_AWS_COMMANDS, args[0] + ' ' + args[1])) return false;
    for (var a = 2; a < args.length; a++) {
      if (args[a] === '--output' && /^(json|text|table)$/.test(args[a + 1] || '')) { a++; continue; }
      if (args[a] === '--region' && /^[a-z0-9-]+$/.test(args[a + 1] || '')) { a++; continue; }
      return false;
    }
    return true;
  }
  if (hasEnv) return false;
  if (prog === 'echo') return true;
  if (prog === 'cut') {
    if (!args.length) return false;
    return args.every(function(t) { return /^-[df][A-Za-z0-9.,]*$/.test(t); });
  }
  if (prog === 'base64') {
    return args.length === 1 && /^(-d|-D|--decode)$/.test(args[0]);
  }
  if (prog === 'curl') {
    var urls = 0;
    for (var j = 0; j < args.length; j++) {
      var t = args[j];
      if (Object.prototype.hasOwnProperty.call(RO_CURL_WITH_VALUE, t)) {
        if (j + 1 >= args.length || args[j + 1].charAt(0) === '-') return false;
        j++;
      } else if (RO_CURL_CLUSTER.test(t) || Object.prototype.hasOwnProperty.call(RO_CURL_LONG, t)) {
        continue;
      } else if (RO_URL.test(t)) {
        urls++;
      } else {
        return false;
      }
    }
    return urls === 1;
  }
  if (prog === 'tr') return args.length === 2 && args[0] === 'QUOTED' && args[1] === 'QUOTED';
  return false;
}

function isReadOnlyCommand(cmd) {
  if (typeof cmd !== 'string' || !cmd.trim()) return false;
  // Los marcadores <VALOR>/<SECRET> son texto inerte
  var s = cmd.replace(/<[A-Z_]+>/g, 'PLACEHOLDER');
  // URL http(s) (o marcador) entre comillas dobles puede llevar ? y &: contenido inerte para el shell
  s = s.replace(RO_QUOTED_URL, 'https://qurl.invalid/x');
  // Cabecera Accept exacta de la API de Heroku (lleva ';'): solo esa cadena literal, entre comillas dobles
  s = s.split('"Accept: application/vnd.heroku+json; version=3"').join('"Accept: heroku"');
  // Cadenas entre comillas dobles: contenido inerte (ya sin @ ni metacaracteres por el filtro de caracteres)
  if (!RO_ALLOWED_CHARS.test(s)) return false;
  s = s.replace(/"[^"]*"/g, 'QUOTED');
  if (s.indexOf('"') !== -1) return false;
  var segments = s.split('|');
  for (var i = 0; i < segments.length; i++) {
    var tokens = segments[i].trim().split(/ +/);
    if (!tokens[0] || !roSegmentOk(tokens)) return false;
  }
  return true;
}

function safeValue(valor, familia) {
  if (typeof valor !== 'string') return null;
  var re = (familia && familia.valorSeguro) || SAFE_VALUE_DEFAULT;
  return re.test(valor) ? valor : null;
}

// Copia propia de LEAD_PARAM_RE (patterns.js); un test comprueba que son identicas.
var LEAD_PARAM_RE_LOCAL = /^[A-Za-z_][A-Za-z0-9_\-]{0,40}$/;

function fillTemplate(tpl, valor, param) {
  return tpl.split('{{VALOR}}').join(valor).split('{{PARAM}}').join(param || '<PARAM>');
}

function leadOf(finding) {
  var l = finding && finding.lead;
  return (l && typeof l === 'object' && !Array.isArray(l)) ? l : null;
}

function buildFicha(finding, familia) {
  if (!finding || !familia) return null;
  var lead = leadOf(finding);
  var param = (lead && typeof lead.parametro === 'string' && LEAD_PARAM_RE_LOCAL.test(lead.parametro)) ? lead.parametro : '<PARAM>';
  var pasos = familia.pasos;
  if (lead && familia.porSumidero && typeof lead.sumidero === 'string' &&
      Object.prototype.hasOwnProperty.call(familia.porSumidero, lead.sumidero)) {
    pasos = familia.porSumidero[lead.sumidero].pasos;
  }
  var plantillas = familia.comandos || [];
  var seguridad = familia;
  var pp = familia.porPatron;
  if (pp && finding.patternName && Object.prototype.hasOwnProperty.call(pp, finding.patternName)) {
    plantillas = [pp[finding.patternName]];
    // un valorSeguro propio del patron (proveedor) tiene prioridad sobre el de la familia
    if (pp[finding.patternName].valorSeguro) seguridad = pp[finding.patternName];
  }
  var safe = safeValue(finding.match, seguridad);
  var valor = safe !== null ? safe : '<VALOR>';
  var usaValor = plantillas.some(function(c) { return c.plantilla.indexOf('{{VALOR}}') !== -1; });
  var comandos = plantillas.map(function(c) {
    var out = { titulo: c.titulo, comando: fillTemplate(c.plantilla, valor, param) };
    if (c.nota) out.nota = c.nota;
    return out;
  });
  return {
    familia: familia.id,
    categoria: familia.categoria,
    cwe: familia.cwe.slice(),
    vrt: familia.vrt,
    prioridad: familia.prioridad,
    impacto: familia.impacto,
    pasos: pasos.slice(),
    evidencia: (familia.evidencia || []).slice(),
    comandos: comandos,
    valorSustituido: safe !== null && usaValor && comandos.length > 0,
    referencias: familia.referencias.map(function(r) { return { label: r.label, url: r.url }; }),
    aviso: comandos.length ? SCOPE_NOTICE : '',
    minima: false
  };
}

// Hosts a los que puede enlazar una referencia propuesta por la IA (el host exacto o un subdominio real).
var TRUSTED_REF_HOSTS = ['cwe.mitre.org', 'capec.mitre.org', 'cve.mitre.org', 'attack.mitre.org', 'nvd.nist.gov', 'csrc.nist.gov',
  'owasp.org', 'developer.mozilla.org', 'portswigger.net', 'rfc-editor.org', 'datatracker.ietf.org'];

function isTrustedRefUrl(url) {
  if (typeof url !== 'string' || /["'<>\s\\]/.test(url)) return false;
  var u;
  try { u = new URL(url); } catch (e) { return false; }
  if (u.protocol !== 'https:' || u.username !== '' || u.password !== '') return false;
  if (u.port !== '' && u.port !== '443') return false;
  var host = u.hostname.toLowerCase();
  if (host.charAt(host.length - 1) === '.') return false;
  for (var i = 0; i < TRUSTED_REF_HOSTS.length; i++) {
    var h = TRUSTED_REF_HOSTS[i];
    if (host === h || (host.length > h.length && host.slice(-(h.length + 1)) === '.' + h)) return true;
  }
  return false;
}

function buildMinimalFicha(finding) {
  var refs = [];
  var cwe = [];
  var list = Array.isArray(finding.references) ? finding.references : [];
  list.forEach(function(r) {
    if (!r || typeof r.url !== 'string' || typeof r.label !== 'string') return;
    if (!/^https:\/\//.test(r.url)) return;
    refs.push({ label: r.label, url: isTrustedRefUrl(r.url) ? r.url : '' });
    var m = /CWE-\d+/.exec(r.label);
    if (m && cwe.indexOf(m[0]) === -1) cwe.push(m[0]);
  });
  if (!refs.length) return null;
  var g = FINDING_CATALOG.generico;
  return {
    familia: g.id,
    categoria: g.categoria,
    cwe: cwe,
    vrt: g.vrt,
    prioridad: g.prioridad,
    impacto: g.impacto,
    pasos: g.pasos.slice(),
    evidencia: [],
    comandos: [],
    valorSustituido: false,
    referencias: refs,
    aviso: '',
    minima: true
  };
}

function getFichaFor(finding) {
  try {
    if (!finding || typeof finding !== 'object') return null;
    var name = finding.patternName;
    if (typeof name !== 'string' || !name) return null;
    if (name === '[DIA] Posible XSS') return buildFicha(finding, FINDING_CATALOG['xss-candidate']);
    if (name === '[DIA] Posible IDOR') return buildFicha(finding, FINDING_CATALOG['idor-candidate']);
    if (/^\s*\[DIA\]/.test(name)) return buildMinimalFicha(finding);
    // prefijo de origen del escaneo de respuestas (background.js: '[RSP] ' + nombre); solo uno, y no [IA]/[DIA]
    if (name.indexOf('[RSP] ') === 0) {
      name = name.slice(6);
      finding = Object.assign({}, finding, { patternName: name });
    }
    if (!Object.prototype.hasOwnProperty.call(PATTERN_TO_FAMILY, name)) return null;
    return buildFicha(finding, FINDING_CATALOG[PATTERN_TO_FAMILY[name]]);
  } catch (e) {
    return null;
  }
}

if (typeof module !== 'undefined' && module.exports) {
  module.exports = {
    FINDING_CATALOG: FINDING_CATALOG,
    PATTERN_TO_FAMILY: PATTERN_TO_FAMILY,
    SCOPE_NOTICE: SCOPE_NOTICE,
    SAFE_VALUE_DEFAULT: SAFE_VALUE_DEFAULT,
    LEAD_PARAM_RE_LOCAL: LEAD_PARAM_RE_LOCAL,
    TRUSTED_REF_HOSTS: TRUSTED_REF_HOSTS,
    isTrustedRefUrl: isTrustedRefUrl,
    isReadOnlyCommand: isReadOnlyCommand,
    safeValue: safeValue,
    getFichaFor: getFichaFor,
    buildFicha: buildFicha
  };
}
