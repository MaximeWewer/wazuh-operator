/*
Copyright 2026.

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
*/

package v1

import (
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// ============================================================================
// OpenSearchAuthConfig CRD - Manages OpenSearch authentication configuration
// ============================================================================

// OpenSearchAuthConfigSpec defines the desired state of OpenSearchAuthConfig
type OpenSearchAuthConfigSpec struct {
	// ClusterRefs lists the WazuhCluster instances this resource targets.
	// Each entry must specify both name and namespace.
	// +kubebuilder:validation:Required
	// +kubebuilder:validation:Required
	// +kubebuilder:validation:MinItems=1
	// +listType=map
	// +listMapKey=name
	// +listMapKey=namespace
	ClusterRefs []ClusterTargetRef `json:"clusterRefs"`

	// BasicAuth configures HTTP Basic authentication against internal users database
	// +optional
	BasicAuth *BasicAuthSpec `json:"basicAuth,omitempty"`

	// OIDC configures OpenID Connect authentication
	// +optional
	OIDC *OIDCAuthSpec `json:"oidc,omitempty"`

	// SAML configures SAML 2.0 authentication
	// +optional
	SAML *SAMLAuthSpec `json:"saml,omitempty"`

	// LDAP configures LDAP/Active Directory authentication
	// +optional
	LDAP *LDAPAuthSpec `json:"ldap,omitempty"`

	// JWT configures JSON Web Token (bearer token) authentication.
	// Tokens are validated against a static signing key or a remote JWKS
	// endpoint, making this suitable for proxy-injected tokens such as
	// Teleport application access (Teleport-Jwt-Assertion header).
	// +optional
	JWT *JWTAuthSpec `json:"jwt,omitempty"`

	// Proxy configures proxy-based authentication where the indexer trusts identity
	// headers set by a front proxy. This is an indexer/API-layer backend only; the
	// dashboard sign-in is unaffected (it keeps basic auth).
	// +optional
	Proxy *ProxyAuthSpec `json:"proxy,omitempty"`

	// Kerberos configures Kerberos/SPNEGO authentication. This is an indexer/API-layer
	// backend only; the dashboard sign-in is unaffected (it keeps basic auth). The krb5.conf
	// and keytab are mounted from a Secret into the indexer config dir.
	// +optional
	Kerberos *KerberosAuthSpec `json:"kerberos,omitempty"`
}

// ============================================================================
// Basic Auth Configuration (T002, T003)
// ============================================================================

// BasicAuthSpec configures HTTP Basic authentication against the internal users
// database. This domain is ALWAYS emitted by the operator regardless of these
// values: the dashboard (kibanaserver), the operator's own API client (admin) and
// securityadmin all authenticate via HTTP Basic, so it cannot be removed without
// locking them out. Use this block only to tune Order/Challenge when adding SSO.
type BasicAuthSpec struct {
	// Enabled is retained for backward compatibility but no longer removes the
	// internal basic auth domain (it is always kept). Setting it to false is
	// ignored and the operator emits a warning. Use Order/Challenge to tune behavior.
	// +kubebuilder:default=true
	Enabled *bool `json:"enabled,omitempty"`

	// Order determines the evaluation order of this auth domain
	// Lower numbers are evaluated first
	// +kubebuilder:validation:Minimum=0
	// +kubebuilder:validation:Maximum=100
	// +kubebuilder:default=0
	Order int `json:"order,omitempty"`

	// Challenge enables the WWW-Authenticate challenge header. Keep this true (the
	// default) so local accounts stay reachable; SSO domains must use challenge=false
	// (their default) since only one domain may issue the challenge.
	// +kubebuilder:default=true
	Challenge *bool `json:"challenge,omitempty"`

	// HTTPEnabled is forced on by the operator (the basic domain must always be
	// usable on the HTTP layer for service accounts); this field has no effect.
	// +kubebuilder:default=true
	HTTPEnabled *bool `json:"httpEnabled,omitempty"`

	// TransportEnabled is forced on by the operator; this field has no effect.
	// +kubebuilder:default=true
	TransportEnabled *bool `json:"transportEnabled,omitempty"`
}

// ============================================================================
// OIDC Configuration (T004)
// ============================================================================

// OIDCAuthSpec configures OpenID Connect authentication
type OIDCAuthSpec struct {
	// Enabled enables OIDC authentication
	// +kubebuilder:default=false
	Enabled bool `json:"enabled,omitempty"`

	// Order determines the evaluation order of this auth domain
	// +kubebuilder:validation:Minimum=0
	// +kubebuilder:validation:Maximum=100
	// +kubebuilder:default=1
	Order *int `json:"order,omitempty"`

	// Challenge enables authentication challenge
	// Should typically be false when multiple auth methods are enabled
	// +kubebuilder:default=false
	Challenge bool `json:"challenge,omitempty"`

	// HTTPEnabled enables authentication on HTTP layer
	// +kubebuilder:default=true
	HTTPEnabled *bool `json:"httpEnabled,omitempty"`

	// ConnectURL is the OpenID Connect discovery endpoint URL
	// Example: https://keycloak.example.com/realms/wazuh/.well-known/openid-configuration
	// +kubebuilder:validation:Required
	ConnectURL string `json:"connectURL"`

	// ClientID is the OAuth 2.0 client ID
	// +kubebuilder:validation:Required
	ClientID string `json:"clientId"`

	// ClientSecretRef references a Secret containing the client secret
	// +optional
	ClientSecretRef *SecretKeyRef `json:"clientSecretRef,omitempty"`

	// SubjectKey is the JWT claim to use as the username
	// +kubebuilder:default="preferred_username"
	SubjectKey string `json:"subjectKey,omitempty"`

	// RolesKey is the JWT claim containing user roles
	// +kubebuilder:default="roles"
	RolesKey string `json:"rolesKey,omitempty"`

	// Scope is the OAuth 2.0 scope to request
	// +kubebuilder:default="openid profile email"
	Scope string `json:"scope,omitempty"`

	// LogoutURL is the URL to redirect after logout
	// +optional
	LogoutURL string `json:"logoutUrl,omitempty"`

	// IdpTLS configures TLS trust for the security plugin's connection to the OIDC
	// discovery endpoint when the IdP presents a certificate signed by a private or
	// otherwise untrusted CA.
	// +optional
	IdpTLS *IdpTLSSpec `json:"idpTLS,omitempty"`

	// Dashboard configures OIDC-specific dashboard settings
	// +optional
	Dashboard *OIDCDashboardSpec `json:"dashboard,omitempty"`
}

// IdpTLSSpec configures TLS trust for the security plugin's connection to an external IdP
// (OIDC discovery endpoint / SAML metadata URL) that presents a certificate signed by a private
// or otherwise untrusted CA. The CA is inlined into the security config, so nothing has to be
// mounted into the indexer.
type IdpTLSSpec struct {
	// EnableSSL turns on the custom TLS settings below. When false (default) the JDK/system trust
	// store is used, which is enough for a publicly-trusted IdP certificate.
	// +optional
	EnableSSL bool `json:"enableSsl,omitempty"`
	// VerifyHostnames verifies the IdP certificate hostname. Defaults to true; set false only for
	// an IdP whose certificate does not match its address.
	// +optional
	VerifyHostnames *bool `json:"verifyHostnames,omitempty"`
	// TrustedCAsSecretRef references a Secret holding the PEM CA bundle to trust for the IdP
	// connection, emitted inline as pemtrustedcas_content. A CA certificate is not secret; a Secret
	// just keeps a multi-line bundle out of the CR. Requires enableSsl: true.
	// +optional
	TrustedCAsSecretRef *SecretKeyRef `json:"trustedCAsSecretRef,omitempty"`
}

// OIDCDashboardSpec configures OIDC settings for OpenSearch Dashboard
type OIDCDashboardSpec struct {
	// RootURL is the dashboard's public base URL (scheme + host, no path). It is emitted as
	// opensearch_security.openid.base_redirect_url. Set it whenever the dashboard is reached
	// through a reverse proxy or Ingress: without it the security plugin builds the OIDC
	// redirect_uri from server.host, so the login flow starts at https://0.0.0.0:5601/auth/openid/login
	// (the in-pod address) instead of your public URL, and the IdP rejects the callback.
	// Example: https://wazuh.example.com
	// +optional
	RootURL string `json:"rootUrl,omitempty"`

	// CookiePasswordRef references a Secret holding the session-cookie signing password
	// (auto-generated and persisted if not set).
	// +optional
	CookiePasswordRef *SecretKeyRef `json:"cookiePasswordRef,omitempty"`

	// AdditionalCookies is the number of extra split cookies opensearch-dashboards may use to
	// store a large OIDC session (emitted as openid.extra_storage.additional_cookies).
	// +optional
	AdditionalCookies []string `json:"additionalCookies,omitempty"`
}

// ============================================================================
// SAML Configuration (T005)
// ============================================================================

// SAMLAuthSpec configures SAML 2.0 authentication
type SAMLAuthSpec struct {
	// Enabled enables SAML authentication
	// +kubebuilder:default=false
	Enabled bool `json:"enabled,omitempty"`

	// Order determines the evaluation order of this auth domain
	// +kubebuilder:validation:Minimum=0
	// +kubebuilder:validation:Maximum=100
	// +kubebuilder:default=2
	Order *int `json:"order,omitempty"`

	// Challenge is ignored for SAML: the SAML domain always challenges, because the
	// dashboard starts a SAML login by reading that challenge from the indexer. The operator
	// also evaluates SAML after basic auth (which then does not challenge), so Basic
	// requests from the dashboard and the operator are not answered with the SAML challenge.
	// +optional
	Challenge bool `json:"challenge,omitempty"`

	// HTTPEnabled enables authentication on HTTP layer
	// +kubebuilder:default=true
	HTTPEnabled *bool `json:"httpEnabled,omitempty"`

	// IdpMetadataURL is the URL to fetch IdP metadata from
	// Either IdpMetadataURL or IdpMetadataFile must be specified
	// +optional
	IdpMetadataURL string `json:"idpMetadataUrl,omitempty"`

	// IdpMetadataFile is the path to IdP metadata XML file
	// Either IdpMetadataURL or IdpMetadataFile must be specified
	// +optional
	IdpMetadataFile string `json:"idpMetadataFile,omitempty"`

	// IdpEntityID is the entity ID of the Identity Provider
	// +kubebuilder:validation:Required
	IdpEntityID string `json:"idpEntityId"`

	// SpEntityID is the entity ID of this Service Provider
	// Usually the Kibana/Dashboard URL
	// +kubebuilder:validation:Required
	SpEntityID string `json:"spEntityId"`

	// KibanaURL is the base URL of OpenSearch Dashboard
	// Used for assertion consumer service URL
	// +kubebuilder:validation:Required
	KibanaURL string `json:"kibanaUrl"`

	// SubjectKey is the SAML attribute to use as the username. Leave it empty (or "NameID")
	// to use the NameID of the assertion; any other value names an assertion attribute.
	// +optional
	SubjectKey string `json:"subjectKey,omitempty"`

	// RolesKey is the SAML attribute containing user roles
	// +optional
	RolesKey string `json:"rolesKey,omitempty"`

	// ExchangeKeyRef references a Secret containing the HMAC256 exchange key
	// Used for signing and encrypting SAML messages
	// +optional
	ExchangeKeyRef *SecretKeyRef `json:"exchangeKeyRef,omitempty"`

	// IdpTLS configures TLS trust for the security plugin's connection to the SAML IdP
	// metadata URL when the IdP presents a certificate signed by a private or otherwise
	// untrusted CA.
	// +optional
	IdpTLS *IdpTLSSpec `json:"idpTLS,omitempty"`

	// Dashboard configures SAML-specific dashboard settings
	// +optional
	Dashboard *SAMLDashboardSpec `json:"dashboard,omitempty"`
}

// SAMLDashboardSpec configures SAML settings for OpenSearch Dashboard
type SAMLDashboardSpec struct {
	// XSRFAllowlist specifies URLs to exclude from XSRF protection
	// Typically includes the SAML ACS endpoint
	// +optional
	XSRFAllowlist []string `json:"xsrfAllowlist,omitempty"`
}

// ============================================================================
// LDAP Configuration (T006)
// ============================================================================

// LDAPAuthSpec configures LDAP/Active Directory authentication
type LDAPAuthSpec struct {
	// Enabled enables LDAP authentication
	// +kubebuilder:default=false
	Enabled bool `json:"enabled,omitempty"`

	// Order determines the evaluation order of this auth domain
	// +kubebuilder:validation:Minimum=0
	// +kubebuilder:validation:Maximum=100
	// +kubebuilder:default=3
	Order *int `json:"order,omitempty"`

	// Challenge enables authentication challenge
	// Should typically be false when multiple auth methods are enabled
	// +kubebuilder:default=false
	Challenge bool `json:"challenge,omitempty"`

	// HTTPEnabled enables authentication on HTTP layer
	// +kubebuilder:default=true
	HTTPEnabled *bool `json:"httpEnabled,omitempty"`

	// TransportEnabled enables authentication on transport layer
	// +kubebuilder:default=false
	TransportEnabled bool `json:"transportEnabled,omitempty"`

	// Hosts is the list of LDAP server hostnames or IPs
	// +kubebuilder:validation:MinItems=1
	Hosts []string `json:"hosts,omitempty"`

	// Authentication configures LDAP authentication settings
	// +kubebuilder:validation:Required
	Authentication LDAPAuthenticationSpec `json:"authentication,omitempty"`

	// Authorization configures LDAP authorization/role mapping
	// +optional
	Authorization *LDAPAuthorizationSpec `json:"authorization,omitempty"`

	// TLS configures LDAP TLS/SSL settings
	// +optional
	TLS *LDAPTLSSpec `json:"tls,omitempty"`
}

// LDAPAuthenticationSpec configures LDAP authentication
type LDAPAuthenticationSpec struct {
	// BindDN is the DN to bind for LDAP searches
	// Example: cn=admin,dc=example,dc=com
	// +optional
	BindDN string `json:"bindDn,omitempty"`

	// BindPasswordRef references a Secret containing the bind password
	// +optional
	BindPasswordRef *SecretKeyRef `json:"bindPasswordRef,omitempty"`

	// UserBase is the base DN for user searches
	// Example: ou=users,dc=example,dc=com
	// +kubebuilder:validation:Required
	UserBase string `json:"userBase"`

	// UserSearch is the LDAP filter for finding users
	// Example: (uid={0}) or (sAMAccountName={0}) for AD
	// +kubebuilder:default="(uid={0})"
	UserSearch string `json:"userSearch,omitempty"`

	// UsernameAttribute is the attribute containing the username
	// +kubebuilder:default="uid"
	UsernameAttribute string `json:"usernameAttribute,omitempty"`
}

// LDAPAuthorizationSpec configures LDAP authorization/role mapping
type LDAPAuthorizationSpec struct {
	// Enabled enables LDAP authorization
	// +kubebuilder:default=true
	Enabled *bool `json:"enabled,omitempty"`

	// RoleBase is the base DN for role searches
	// Example: ou=groups,dc=example,dc=com
	// +kubebuilder:validation:Required
	RoleBase string `json:"roleBase"`

	// RoleSearch is the LDAP filter for finding roles
	// Example: (member={0}) or (memberUid={1})
	// +kubebuilder:default="(member={0})"
	RoleSearch string `json:"roleSearch,omitempty"`

	// UserRoleName is the user attribute for role membership
	// Example: memberOf (for AD)
	// +optional
	UserRoleName string `json:"userRoleName,omitempty"`

	// RoleName is the attribute containing the role name
	// +kubebuilder:default="cn"
	RoleName string `json:"roleName,omitempty"`

	// ResolveNestedRoles enables nested group resolution
	// +kubebuilder:default=false
	ResolveNestedRoles bool `json:"resolveNestedRoles,omitempty"`

	// SkipUsers disables user authorization (role-only mode)
	// +kubebuilder:default=false
	SkipUsers bool `json:"skipUsers,omitempty"`
}

// LDAPTLSSpec configures LDAP TLS/SSL settings
type LDAPTLSSpec struct {
	// EnableSSL enables LDAPS (port 636)
	// +kubebuilder:default=false
	EnableSSL bool `json:"enableSsl,omitempty"`

	// EnableStartTLS enables STARTTLS on standard port
	// +kubebuilder:default=false
	EnableStartTLS bool `json:"enableStartTls,omitempty"`

	// VerifyHostnames enables hostname verification
	// +kubebuilder:default=true
	VerifyHostnames *bool `json:"verifyHostnames,omitempty"`

	// TrustAllCertificates disables certificate verification (insecure)
	// +kubebuilder:default=false
	TrustAllCertificates bool `json:"trustAllCertificates,omitempty"`

	// PemTrustedCAsFilepath is the path to trusted CA certificates
	// +optional
	PemTrustedCAsFilepath string `json:"pemTrustedCasFilepath,omitempty"`

	// TrustedCAsSecretRef references a Secret holding the PEM CA bundle to trust for the
	// LDAPS/StartTLS connection, emitted inline as pemtrustedcas_content. A CA certificate
	// is not secret; a Secret just keeps a multi-line bundle out of the CR. Mutually
	// exclusive with pemTrustedCAsFilepath per OpenSearch.
	// +optional
	TrustedCAsSecretRef *SecretKeyRef `json:"trustedCAsSecretRef,omitempty"`
}

// ============================================================================
// JWT Configuration
// ============================================================================

// JWTAuthSpec configures JSON Web Token (bearer token) authentication.
// Reference: https://docs.opensearch.org/latest/security/authentication-backends/jwt/
//
// Exactly one verification source must be provided: a static SigningKeyRef
// (shared HMAC secret or PEM public key) or a remote JwksURL. For Teleport,
// point JwksURL at the proxy JWKS endpoint and set JwtHeader to
// "Teleport-Jwt-Assertion".
type JWTAuthSpec struct {
	// Enabled enables JWT authentication
	// +kubebuilder:default=false
	Enabled bool `json:"enabled,omitempty"`

	// Order determines the evaluation order of this auth domain
	// +kubebuilder:validation:Minimum=0
	// +kubebuilder:validation:Maximum=100
	// +kubebuilder:default=4
	Order *int `json:"order,omitempty"`

	// Challenge enables authentication challenge
	// JWT is non-interactive; this should stay false when other domains are enabled
	// +kubebuilder:default=false
	Challenge bool `json:"challenge,omitempty"`

	// HTTPEnabled enables authentication on HTTP layer
	// +kubebuilder:default=true
	HTTPEnabled *bool `json:"httpEnabled,omitempty"`

	// TransportEnabled enables authentication on transport layer
	// +kubebuilder:default=false
	TransportEnabled bool `json:"transportEnabled,omitempty"`

	// SigningKeyRef references a Secret containing the JWT signing key used to
	// verify token signatures. The value is base64-decoded by the security plugin
	// with a strict decoder (no embedded newlines): for HMAC it is the base64-encoded
	// shared secret; for RSA/ECDSA it is the base64 of the DER public key on a single
	// line (the PEM body with headers and line breaks stripped) - a wrapped multi-line
	// PEM fails to parse. Works on all OpenSearch versions (jwt authenticator).
	// Either SigningKeyRef or JwksURL must be specified.
	// +optional
	SigningKeyRef *SecretKeyRef `json:"signingKeyRef,omitempty"`

	// JwksURL is the JSON Web Key Set endpoint used to fetch public keys for
	// signature verification. Use this for issuers that rotate keys, such as
	// Teleport (e.g. https://teleport.example.com/.well-known/jwks.json).
	// Routed automatically to the authenticator the target OpenSearch version
	// supports: the openid authenticator on < 3.3, the native jwt authenticator on
	// >= 3.3 (which is the first version whose jwt authenticator accepts jwks_uri).
	// Either SigningKeyRef or JwksURL must be specified.
	// +optional
	JwksURL string `json:"jwksUrl,omitempty"`

	// JwtHeader is the HTTP header carrying the bearer token.
	// Defaults to "Authorization" (expects a "Bearer <token>" value).
	// Teleport application access injects "Teleport-Jwt-Assertion".
	// +kubebuilder:default="Authorization"
	JwtHeader string `json:"jwtHeader,omitempty"`

	// JwtURLParameter reads the token from a URL query parameter instead of a
	// header. Mutually exclusive with header-based extraction in practice.
	// +optional
	JwtURLParameter string `json:"jwtUrlParameter,omitempty"`

	// SubjectKey is the JWT claim to use as the username.
	// When empty, OpenSearch falls back to the standard "sub" claim.
	// +optional
	SubjectKey string `json:"subjectKey,omitempty"`

	// RolesKey is the JWT claim containing the user's backend roles.
	// +optional
	RolesKey string `json:"rolesKey,omitempty"`

	// RequiredAudience rejects tokens whose "aud" claim does not match.
	// +optional
	RequiredAudience string `json:"requiredAudience,omitempty"`

	// RequiredIssuer rejects tokens whose "iss" claim does not match.
	// +optional
	RequiredIssuer string `json:"requiredIssuer,omitempty"`

	// ClockSkewToleranceSeconds is the allowed leeway when validating the
	// "exp" and "nbf" claims, to absorb clock drift between issuer and cluster.
	// +kubebuilder:validation:Minimum=0
	// +optional
	ClockSkewToleranceSeconds int `json:"clockSkewToleranceSeconds,omitempty"`
}

// ============================================================================
// Proxy Configuration
// ============================================================================

// ProxyAuthSpec configures proxy-based authentication (the indexer trusts identity
// headers set by a front proxy). Applies to the indexer/API layer; the dashboard
// sign-in is unaffected.
// Reference: https://docs.opensearch.org/latest/security/authentication-backends/proxy/
type ProxyAuthSpec struct {
	// Enabled enables proxy-based authentication (the indexer trusts identity headers set by a
	// front proxy). Applies to the indexer/API layer; the dashboard sign-in is unaffected.
	// +kubebuilder:default=false
	Enabled bool `json:"enabled,omitempty"`
	// Order - evaluation order of this auth domain.
	// +kubebuilder:validation:Minimum=0
	// +kubebuilder:validation:Maximum=100
	// +kubebuilder:default=5
	Order *int `json:"order,omitempty"`
	// HTTPEnabled enables the domain on the HTTP layer.
	// +kubebuilder:default=true
	HTTPEnabled *bool `json:"httpEnabled,omitempty"`
	// TransportEnabled - proxy identity headers only arrive over HTTP; leave false.
	// +kubebuilder:default=false
	TransportEnabled bool `json:"transportEnabled,omitempty"`
	// UserHeader is the header carrying the authenticated username.
	// +kubebuilder:default="x-proxy-user"
	UserHeader string `json:"userHeader,omitempty"`
	// RolesHeader is the header carrying the comma-separated backend roles.
	// +kubebuilder:default="x-proxy-roles"
	RolesHeader string `json:"rolesHeader,omitempty"`
	// RolesSeparator separates roles in RolesHeader.
	// +kubebuilder:default=","
	RolesSeparator string `json:"rolesSeparator,omitempty"`
	// Extended uses the extended-proxy authenticator, which additionally forwards user
	// attributes (headers prefixed by AttrHeaderPrefix) for document-level security.
	// +optional
	Extended bool `json:"extended,omitempty"`
	// AttrHeaderPrefix is the header prefix for extended-proxy user attributes.
	// +kubebuilder:default="x-proxy-ext-"
	AttrHeaderPrefix string `json:"attrHeaderPrefix,omitempty"`
	// XFF configures proxy detection (required - without it the plugin ignores the identity headers).
	// +kubebuilder:validation:Required
	XFF ProxyXFFSpec `json:"xff"`
}

// ProxyXFFSpec configures X-Forwarded-For based proxy detection.
type ProxyXFFSpec struct {
	// InternalProxies is a regular expression matching the IP addresses of all trusted proxies.
	// Use ".*" to trust every internal proxy. Required.
	// +kubebuilder:validation:Required
	// +kubebuilder:validation:MinLength=1
	InternalProxies string `json:"internalProxies"`
	// RemoteIPHeader is the header carrying the client IP chain.
	// +kubebuilder:default="x-forwarded-for"
	RemoteIPHeader string `json:"remoteIpHeader,omitempty"`
}

// ============================================================================
// Kerberos Configuration
// ============================================================================

// KerberosAuthSpec configures Kerberos/SPNEGO authentication.
// Reference: https://docs.opensearch.org/latest/security/authentication-backends/kerberos/
//
// Kerberos is an indexer/API-layer backend only: the security plugin validates the SPNEGO
// token in the "Authorization: Negotiate" header against the service keytab. It requires
// three static settings in opensearch.yml (krb5_filepath, acceptor_keytab_filepath,
// acceptor_principal) plus the krb5.conf + keytab mounted from a Secret into the indexer
// config dir. The dashboard sign-in is unaffected (it keeps basic auth).
type KerberosAuthSpec struct {
	// Enabled enables Kerberos authentication
	// +kubebuilder:default=false
	Enabled bool `json:"enabled,omitempty"`

	// Order determines the evaluation order of this auth domain
	// +kubebuilder:validation:Minimum=0
	// +kubebuilder:validation:Maximum=100
	// +kubebuilder:default=6
	Order *int `json:"order,omitempty"`

	// Challenge sends the SPNEGO "WWW-Authenticate: Negotiate" challenge. Only one auth domain
	// may challenge; keep this false (the operator's basic domain challenges) unless you switch
	// basicAuth.challenge to false and want interactive Kerberos.
	// +kubebuilder:default=false
	Challenge bool `json:"challenge,omitempty"`

	// KrbDebug logs Kerberos debug output to stdout.
	// +kubebuilder:default=false
	KrbDebug bool `json:"krbDebug,omitempty"`

	// StripRealmFromPrincipal strips the realm from the authenticated username. Pointer so the
	// documented default (true) is only overridden when explicitly set.
	// +optional
	StripRealmFromPrincipal *bool `json:"stripRealmFromPrincipal,omitempty"`

	// AcceptorPrincipal is the service principal the plugin uses (must exist in the keytab),
	// e.g. "HTTP/opensearch.example.com". Required.
	// +kubebuilder:validation:Required
	// +kubebuilder:validation:MinLength=1
	AcceptorPrincipal string `json:"acceptorPrincipal"`

	// CredentialsSecret names a Secret (same namespace as this CR) that holds the krb5.conf and
	// the keytab. It is mounted as a directory into the indexer config dir; nothing is inlined.
	// +kubebuilder:validation:Required
	// +kubebuilder:validation:MinLength=1
	CredentialsSecret string `json:"credentialsSecret"`

	// Krb5ConfKey is the Secret key holding the krb5.conf.
	// +kubebuilder:default="krb5.conf"
	Krb5ConfKey string `json:"krb5ConfKey,omitempty"`

	// KeytabKey is the Secret key holding the keytab.
	// +kubebuilder:default="opensearch.keytab"
	KeytabKey string `json:"keytabKey,omitempty"`
}

// ============================================================================
// Status
// ============================================================================

// OpenSearchAuthConfigStatus defines the observed state of OpenSearchAuthConfig
type OpenSearchAuthConfigStatus struct {
	// Phase is the current phase (Pending, Ready, Failed)
	// +optional
	Phase OpenSearchResourcePhase `json:"phase,omitempty"`

	// Message provides additional information about the current phase
	// +optional
	Message string `json:"message,omitempty"`

	// Conditions represent the latest available observations
	// +listType=map
	// +listMapKey=type
	// +optional
	Conditions []metav1.Condition `json:"conditions,omitempty"`

	// LastSyncTime is when the auth config was last synced to OpenSearch
	// +optional
	LastSyncTime *metav1.Time `json:"lastSyncTime,omitempty"`

	// ObservedGeneration is the last observed generation
	// +optional
	ObservedGeneration int64 `json:"observedGeneration,omitempty"`

	// ClusterStatuses reports per-target-cluster reconciliation state.
	// +listType=map
	// +listMapKey=name
	// +listMapKey=namespace
	// +optional
	ClusterStatuses []OpenSearchClusterStatus `json:"clusterStatuses,omitempty"`

	// ActiveAuthDomains lists the currently active authentication domains
	// +optional
	ActiveAuthDomains []string `json:"activeAuthDomains,omitempty"`

	// ConfigSynced indicates if the security config is in sync
	// +optional
	ConfigSynced bool `json:"configSynced,omitempty"`

	// DashboardConfigSynced indicates if the dashboard config is in sync
	// +optional
	DashboardConfigSynced bool `json:"dashboardConfigSynced,omitempty"`
}

// ============================================================================
// CRD Definition
// ============================================================================

// +kubebuilder:object:root=true
// +kubebuilder:storageversion
// +kubebuilder:subresource:status
// +kubebuilder:resource:scope=Namespaced,shortName=osauthconfig;osauth
// +kubebuilder:printcolumn:name="Phase",type=string,JSONPath=`.status.phase`
// +kubebuilder:printcolumn:name="Basic",type=boolean,JSONPath=`.spec.basicAuth.enabled`
// +kubebuilder:printcolumn:name="OIDC",type=boolean,JSONPath=`.spec.oidc.enabled`
// +kubebuilder:printcolumn:name="SAML",type=boolean,JSONPath=`.spec.saml.enabled`
// +kubebuilder:printcolumn:name="LDAP",type=boolean,JSONPath=`.spec.ldap.enabled`
// +kubebuilder:printcolumn:name="JWT",type=boolean,JSONPath=`.spec.jwt.enabled`
// +kubebuilder:printcolumn:name="Proxy",type=boolean,JSONPath=`.spec.proxy.enabled`
// +kubebuilder:printcolumn:name="Kerberos",type=boolean,JSONPath=`.spec.kerberos.enabled`
// +kubebuilder:printcolumn:name="Age",type=date,JSONPath=`.metadata.creationTimestamp`

// OpenSearchAuthConfig is the Schema for the opensearchauthconfigs API
// It manages authentication configuration for OpenSearch clusters including
// basic auth, OIDC, SAML, LDAP, and JWT authentication methods.
type OpenSearchAuthConfig struct {
	metav1.TypeMeta   `json:",inline"`
	metav1.ObjectMeta `json:"metadata,omitempty"`

	Spec   OpenSearchAuthConfigSpec   `json:"spec,omitempty"`
	Status OpenSearchAuthConfigStatus `json:"status,omitempty"`
}

// +kubebuilder:object:root=true

// OpenSearchAuthConfigList contains a list of OpenSearchAuthConfig
type OpenSearchAuthConfigList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitempty"`
	Items           []OpenSearchAuthConfig `json:"items"`
}

func init() {
	SchemeBuilder.Register(&OpenSearchAuthConfig{}, &OpenSearchAuthConfigList{})
}
