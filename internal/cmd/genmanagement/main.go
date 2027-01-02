// Command genmanagement generates the CONTRACT §27 management surface.
//
// It reads management-registry.json (the 190 operations across 28 namespaces,
// maintained in ilpanich/axiam and vendored here) plus openapi.json for the
// schemas those operations carry, and writes:
//
//   - management_models.go        — every request and response type
//   - management_<namespace>.go   — one namespace handle per namespace
//   - management_api.go           — the accessors on *Client
//   - management_surface_generated_test.go — one conformance case per operation
//
// Run with -check to verify the committed output is current; that is what CI
// runs, so a registry change that is not regenerated fails the build rather
// than shipping a surface that disagrees with the contract.
//
// Layout is decided by go/format rather than by this program's line breaking,
// the same way gofmt decides it for hand-written code.
//
//	go run ./internal/cmd/genmanagement
//	go run ./internal/cmd/genmanagement -check
package main

import (
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"go/format"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// implicitTenantNamespaces are the namespaces where {tenant_id} names the
// calling CONTEXT and so defaults from the client (§27.4 rule 3). Everywhere
// else — Tenants, and the signing CAs under CaCertificates — it names the
// object being acted on and stays an ordinary argument.
var implicitTenantNamespaces = map[string]bool{
	"directory":       true,
	"email_config":    true,
	"saml":            true,
	"settings":        true,
	"ssf":             true,
	"webauthn_policy": true,
}

// explicitNullFields are the members where an explicit JSON null is a different
// value from an absent member (§27.4 rule 5, "null is not absent"), keyed by
// schema name. §30.2 names two on UpdateDirectoryConfig — null clears the
// value, absence keeps it — and §29.8 test 8 asks the same of a response:
// SamlIdpInfo's two credential ids are null when the slot is empty, and that
// null must stay distinct from an absent member. §27.15 note 8 (contract 1.60)
// names the eleven nullable members of UpdateFederationConfigRequest: an explicit
// null clears each, an omitted one leaves it. They are generated as
// Nullable[T] (nullable.go) with `omitzero`. A name list rather than a schema
// rule, because the export spells every optional member ["string","null"] and
// cannot say which ones null clears.
var explicitNullFields = map[string]map[string]bool{
	"UpdateDirectoryConfig": {"group_base_dn": true, "group_filter": true},
	"SamlIdpInfo":           {"active_credential_id": true, "next_credential_id": true},
	"UpdateFederationConfigRequest": {
		"metadata_url":                  true,
		"idp_signing_cert_pem":          true,
		"idp_metadata_signing_cert_pem": true,
		"provider_slug":                 true,
		"authorization_endpoint":        true,
		"token_endpoint":                true,
		"userinfo_endpoint":             true,
		"apple_team_id":                 true,
		"apple_key_id":                  true,
		"button_icon":                   true,
		"idp_entity_id":                 true,
	},
}

// valueOptionalFields lists request members that contract 1.77 (§27.19 d)
// made optional but that this SDK already exposed by value. Turning them into
// pointers would break every caller, so they stay values with `omitempty`: the
// zero value ("" or 0, neither of which the server accepts) is omitted and the
// server's default applies.
var valueOptionalFields = map[string]map[string]bool{
	"CreateCertificateRequest":  {"key_algorithm": true, "validity_days": true},
	"SignCertificateCsrRequest": {"validity_days": true},
	"CreatePgpKeyRequest":       {"algorithm": true},
}

// callSiteNotes is the call-site documentation the contract makes an SDK repeat
// (§29.3, §30.3, §31.3, §32.2), keyed by the registry's namespace-qualified
// operation name and appended to the generated method's doc comment.
var callSiteNotes = map[string]string{
	"directory.set": "MOVING THE CONNECTION REQUIRES THE SECRET AGAIN (§30.3 rule 2): a Set that " +
		"changes URL, StartTLS, BindDn or TrustAnchorsPEM without BindSecret is refused 400 and " +
		"changes nothing. The SDK holds no copy of the secret and cannot re-send one for you. " +
		"BindSecret is required while the tenant has no configuration; otherwise absent keeps the " +
		"stored secret. Every other optional member left out is RESET TO ITS DEFAULT — start from " +
		"DirectoryConfig.ToInput(). An enabled directory and an effective opaque_mode = required " +
		"never coexist (409); without the deployment's directory key a write carrying a secret is 503.",
	"directory.update": "MOVING THE CONNECTION REQUIRES THE SECRET AGAIN (§30.3 rule 2): an Update " +
		"that changes URL, StartTLS, BindDn or TrustAnchorsPEM without BindSecret is refused 400 and " +
		"changes nothing; the SDK holds no copy of the secret to re-send. A member left nil (or, for " +
		"GroupBaseDn / GroupFilter, left absent) is not sent and stays as stored; GroupBaseDn / " +
		"GroupFilter set to NullOf[string]() are sent as null and clear the value. An enabled " +
		"directory and an effective opaque_mode = required never coexist (409).",
	"directory.delete": "DELETING STOPS THE DIRECTORY, AND ONLY THAT (§30.3 rule 5): directory " +
		"accounts can no longer sign in with a password — there is no fallback to a local hash — " +
		"and the sync stops. Sessions, refresh tokens and passkeys those accounts already hold keep " +
		"working until they expire or the accounts are deactivated. There is no unlink: a linked " +
		"account stays a directory account.",
	"directory.link_account": "SIGNS THE ACCOUNT'S OWNER OUT EVERYWHERE (§30.3 rule 6): linking " +
		"deletes the account's WebAuthn credentials and federation links, revokes its User " +
		"certificates, all its sessions and its OAuth2 refresh tokens (TOTP is kept). The entry is " +
		"found by the account's own username; a repeat on an already-linked account answers " +
		"WasAlreadyLinked and repeats the revocations.",
	"saml.create_service_provider": "SpSigningCertPEM must be RSA (2048 bits or more) or ECDSA on " +
		"P-256, P-384 or P-521; an ECDSA CERTIFICATE VERIFIES HTTP-POST REQUESTS ONLY — the " +
		"HTTP-Redirect binding is RSA-only (§29.3 rule 2). EncryptAssertions: true is refused while " +
		"encryption is unimplemented. EntityID is unique per tenant (409) and immutable once created.",
	"saml.update_service_provider": "An omitted member takes its DEFAULT, not its stored value: " +
		"Enabled and SignResponses default to true, NameIDFormat to persistent, the other flags to " +
		"false, certificates and SloURL / SloBinding to null, the lists to empty (§29.2). Start from " +
		"GetServiceProvider and SAMLServiceProvider.ToInput(). EntityID is immutable: changing it is " +
		"400 — register a new service provider instead (§29.3 rule 3). An ECDSA SpSigningCertPEM " +
		"verifies HTTP-POST requests only; HTTP-Redirect is RSA-only.",
	"saml.delete_service_provider": "Ends no session: users already signed in to the SP stay " +
		"signed in there until their SP session ends (§29.3 rule 5).",
	"saml.parse_sp_metadata": "PARSES AND STORES NOTHING (§29.3 rule 6): the result is a draft to " +
		"review and pass to CreateServiceProvider. Exactly one of MetadataXml and MetadataURL must " +
		"be set — build the body with ParseSAMLSpMetadataFromURL or ParseSAMLSpMetadataFromXML; " +
		"both or neither is refused locally with a *ValidationError, before any request. The " +
		"metadata's own signature is not evaluated. 503 in a server built without SAML.",
	"saml.issue_idp_credential": "Generates an RSA-4096 key on the server, which takes seconds; " +
		"the key is never returned. An occupied slot is 409 (§29.3 rule 7).",
	"saml.promote_idp_credential": "credentialID must be the tenant's current next credential; in " +
		"one transaction the old active is retired — its key destroyed — and next becomes active " +
		"(§29.3 rule 7).",
	"saml.retire_idp_credential": "RETIRING THE ACTIVE CREDENTIAL WITH NO SUCCESSOR STOPS SAML " +
		"SIGN-ON FOR THE WHOLE TENANT AT ONCE (§29.3 rule 7) — it is the incident response to a " +
		"leaked key. The key is destroyed. The safe rotation is: issue into next, wait until every " +
		"SP has refreshed the metadata, then promote.",
	"federation.update_config": "A SPARSE update (§27.15 note 8): a member left nil, or a " +
		"Nullable left absent, is not sent and stays as stored. The eleven Nullable members " +
		"(MetadataURL, IdpSigningCertPEM, IdpMetadataSigningCertPEM, ProviderSlug, the three " +
		"OAuth2 endpoints, AppleTeamID, AppleKeyID, ButtonIcon, IdpEntityID) set to NullOf[string]() are sent " +
		"as null and CLEAR the stored value — still under the relational rules: an OAuth2 " +
		"configuration's three endpoints cannot be cleared (400), and AppleTeamID / AppleKeyID " +
		"clear only together. The other members cannot be cleared. AllowSha1Signatures and " +
		"IdpMetadataSigningCertPEM apply to SAML configurations only (400 otherwise).",
	"ssf.update_stream": "An omitted optional member takes its default (§32.2) — EXCEPT " +
		"AuthorizationHeader, WHICH ABSENT KEEPS THE STORED ONE — unless the update moves " +
		"EndpointURL to another scheme, host or port while a header is stored: then it must carry " +
		"AuthorizationHeader again or ClearAuthorizationHeader: true, else 400 (§32.3 rule 5). " +
		"Start from SsfStream.ToInput(), or from SsfStream.ToInputWith(changes) when the update " +
		"changes the stream (it cuts EventsRequested to a lowered EventsAllowed for you). An " +
		"update overtaken by the receiver's own write is 409: read the stream again.\n\n" +
		"THE THREE MEANINGS OF EventsRequested ON AN UPDATE (§32.2, contract 1.61): a nil slice " +
		"(absent) RESETS the stream to every event of EventsAllowed, as on create — it widens a " +
		"narrowing the receiver made, and AXIAM then sends the receiver more events about the " +
		"tenant's users than it asked for; an empty non-nil slice ([]SsfEventType{}) is sent as [] " +
		"and is stored as the receiver's \"none\": it does not widen, and the stream carries " +
		"nothing; a list is stored as given and refused (400) if any entry is outside " +
		"EventsAllowed. A raw API client with no SDK is bound by the same meaning: an " +
		"events_requested left out of the PUT resets the stream. An omitted optional member takes " +
		"its default on every update: Description, EndpointURL and StatusReason null, " +
		"SubjectFormat iss_sub, Status enabled, ClearAuthorizationHeader false.",
	"scim_targets.create": "Credential is required here (§31.3 rule 2). It is write-only: no " +
		"response ever carries it, and the SDK keeps no copy.",
	"scim_targets.update": "THE CREDENTIAL IS BOUND TO ITS URL (§31.3 rule 2): absent Credential " +
		"keeps the stored one — except that changing BaseURL of a bearer target, Auth.TokenURL or " +
		"BaseURL of a client-credentials target, or Auth.Type, without Credential in the same write " +
		"is refused 400 and changes nothing. The SDK holds no credential to re-send. Every other " +
		"member left out takes its default — start from SCIMTargetResponse.ToInput(). An update " +
		"overtaken by another administrator's write is 409 (§31.3 rule 4): reload, then retry yourself.",
	"scim_targets.delete": "DEPROVISIONS NOTHING DOWNSTREAM (§31.3 rule 8): the users and groups " +
		"AXIAM created in the service provider stay there, and AXIAM no longer knows them. To " +
		"remove them, set Deprovision to delete, let AXIAM push, and only then delete the target.",
	"scim_targets.reconcile": "Starts a reconciliation in the background and answers 202; its " +
		"outcome is on the target's State (§31.3 rule 7). 409 while a run holds the claim, within " +
		"five minutes of the last one, or for a disabled target.",
}

// prechecks are local checks a generated operation runs on its body before any
// I/O, by name of a hand-written function in management_checks.go.
var prechecks = map[string]string{
	"saml.parse_sp_metadata": "checkParseSAMLSpMetadata",
	// §5.2.3 rule 1: an empty tenant scope is neither sent nor silently
	// dropped.
	"roles.assign_to_user":            "checkAssignRoleToUser",
	"roles.assign_to_group":           "checkAssignRoleToGroup",
	"roles.assign_to_service_account": "checkAssignRoleToServiceAccount",
}

// precheckTestBodies is the body the generated surface test sends to an
// operation with a precheck — the minimal literal every other case uses would
// be refused locally.
var precheckTestBodies = map[string]string{
	"saml.parse_sp_metadata": `ParseSAMLSpMetadataFromURL("https://sp.example/metadata")`,
}

// renamedSchemas are schema names that would collide with a type this package
// already exports. The generated surface shares one package with the rest of
// the SDK, so a duplicate name is a compile error rather than a shadowing.
var renamedSchemas = map[string]string{
	// §23's OpaqueEnrollment (opaque.go) is the enrolment *result* a caller
	// receives; this is the registration payload a caller *sends* when
	// creating a user. Different shapes, same server-side vocabulary.
	"OpaqueEnrollment": "OpaqueEnrollmentPayload",
	// Sensitive, Page and PageRequest are this package's own §7/§27 types.
	"Page":        "PageSchema",
	"PageRequest": "PageRequestSchema",
	"Sensitive":   "SensitiveSchema",
	// §1's AccessCheck/AccessResult in authz.go.
	"AccessCheck":  "AccessCheckSchema",
	"AccessResult": "AccessResultSchema",
	// §2's error types.
	"FieldError": "FieldErrorSchema",
}

const banner = `// Code generated by internal/cmd/genmanagement. DO NOT EDIT.
//
// Generated from management-registry.json and openapi.json. Regenerate with
// ` + "`go run ./internal/cmd/genmanagement`" + `; CI verifies the committed output
// is current.

`

const exampleUUID = "11111111-1111-4111-8111-111111111111"
const exampleTime = "2026-08-26T00:00:00Z"

// ---------------------------------------------------------------------------
// Registry and spec
// ---------------------------------------------------------------------------

type param struct {
	Name     string `json:"name"`
	Format   string `json:"format"`
	Required bool   `json:"required"`
	// Type is `any` because the registry writes a nullable query parameter's
	// type as the array ["string","null"] rather than a bare string. Every
	// query parameter on this surface travels as a string except a REQUIRED
	// one the registry types as the bare string "integer" (the `version` of
	// a network delete, contract 1.62): that one is an int64 argument, so
	// the version a caller read is passed exactly and a non-number cannot be
	// spelled. Decoding must not fail on the array shape either way.
	Type any `json:"type"`
}

// isRequiredInteger reports whether q is a required query parameter the
// registry types as an integer. See param.Type.
func isRequiredInteger(q param) bool {
	t, ok := q.Type.(string)
	return q.Required && ok && t == "integer"
}

type response struct {
	Status int    `json:"status"`
	Kind   string `json:"kind"`
	Schema string `json:"schema"`
	// ProjectedFields are the properties a list projection adds on top of the
	// named base schema. certificates.list answers Certificate plus
	// bound_service_account_id, a graph edge the server resolves for the whole
	// page in one query, and expresses as an allOf of the $ref and an anonymous
	// object. CONTRACT §27.11 rule 4 lets an SDK carry that as an optional field
	// on the base type, which is what projectionMap below does.
	ProjectedFields []projectedField `json:"projected_fields"`
}

// projectedField is one property a list projection adds to its base schema.
type projectedField struct {
	Name     string `json:"name"`
	Type     any    `json:"type"`
	Format   string `json:"format"`
	Required bool   `json:"required"`
}

type operation struct {
	Method                  string   `json:"method"`
	Path                    string   `json:"path"`
	PathParams              []param  `json:"path_params"`
	QueryParams             []param  `json:"query_params"`
	Paginated               bool     `json:"paginated"`
	RequestBody             string   `json:"request_body"`
	RequestSchema           string   `json:"request_schema"`
	Response                response `json:"response"`
	SensitiveResponseFields []string `json:"sensitive_response_fields"`
	SensitiveRequestFields  []string `json:"sensitive_request_fields"`
	UpdateStyle             string   `json:"update_style"`
	Summary                 string   `json:"summary"`
	Authenticated           *bool    `json:"authenticated"`
}

type namespace struct {
	Doc        string               `json:"doc"`
	Operations map[string]operation `json:"operations"`
	order      []string
}

type registry struct {
	SpecVersion    string               `json:"spec_version"`
	OperationCount int                  `json:"operation_count"`
	NamespaceCount int                  `json:"namespace_count"`
	Namespaces     map[string]namespace `json:"namespaces"`
	order          []string
}

var reg registry
var schemas map[string]json.RawMessage
var root string

// orderedKeys reads the key order of a JSON object as it appears in the file,
// so generated output follows the registry's own order rather than Go's
// randomised map iteration — which would make every regeneration a diff.
func orderedKeys(raw []byte) []string {
	dec := json.NewDecoder(bytes.NewReader(raw))
	if _, err := dec.Token(); err != nil { // opening brace
		return nil
	}
	var keys []string
	depth := 0
	for dec.More() {
		tok, err := dec.Token()
		if err != nil {
			return keys
		}
		if depth == 0 {
			keys = append(keys, tok.(string))
			var skip json.RawMessage
			if err := dec.Decode(&skip); err != nil {
				return keys
			}
		}
	}
	return keys
}

func load() error {
	regRaw, err := os.ReadFile(filepath.Join(root, "management-registry.json"))
	if err != nil {
		return err
	}
	if err := json.Unmarshal(regRaw, &reg); err != nil {
		return err
	}

	var regObj struct {
		Namespaces json.RawMessage `json:"namespaces"`
	}
	if err := json.Unmarshal(regRaw, &regObj); err != nil {
		return err
	}
	reg.order = orderedKeys(regObj.Namespaces)

	var nsRaw map[string]json.RawMessage
	if err := json.Unmarshal(regObj.Namespaces, &nsRaw); err != nil {
		return err
	}
	for name, raw := range nsRaw {
		var holder struct {
			Operations json.RawMessage `json:"operations"`
		}
		if err := json.Unmarshal(raw, &holder); err != nil {
			return err
		}
		ns := reg.Namespaces[name]
		ns.order = orderedKeys(holder.Operations)
		reg.Namespaces[name] = ns
	}

	specRaw, err := os.ReadFile(filepath.Join(root, "openapi.json"))
	if err != nil {
		return err
	}
	var spec struct {
		Components struct {
			Schemas map[string]json.RawMessage `json:"schemas"`
		} `json:"components"`
	}
	if err := json.Unmarshal(specRaw, &spec); err != nil {
		return err
	}
	schemas = spec.Components.Schemas
	return nil
}

// ---------------------------------------------------------------------------
// Naming
// ---------------------------------------------------------------------------

// initialisms Go style guide requires be fully capitalised in identifiers.
var initialisms = map[string]string{
	"id": "ID", "ids": "IDs", "url": "URL", "uri": "URI", "api": "API",
	"ca": "CA", "csr": "CSR", "pem": "PEM", "json": "JSON", "http": "HTTP",
	"https": "HTTPS", "tls": "TLS", "mtls": "MTLS", "sso": "SSO", "mfa": "MFA",
	"totp": "TOTP", "oauth2": "OAuth2", "oidc": "OIDC", "saml": "SAML",
	"scim": "SCIM", "pgp": "PGP", "jwt": "JWT", "jwks": "JWKS", "uuid": "UUID",
	"smtp": "SMTP", "acl": "ACL", "rbac": "RBAC", "mds": "MDS", "aaguid": "AAGUID",
	"ttl": "TTL", "crl": "CRL", "ocsp": "OCSP", "ip": "IP", "cn": "CN",
	"dns": "DNS",
}

// splitWords breaks an identifier into words on separators AND on case
// boundaries, so a schema name the spec writes in CamelCase gets the same
// initialism treatment as a snake_case operation name.
//
// Without the case split the surface is inconsistent with itself: the namespace
// scim_tokens becomes SCIMTokens (it has an underscore to split on) while the
// schema CreateScimTokenRequest stays Scim (it does not), and the SDK ends up
// with SCIMTokens().Create(CreateScimTokenRequest{}) — two spellings of one
// initialism in a single call.
func splitWords(s string) []string {
	var words []string
	var current strings.Builder
	flush := func() {
		if current.Len() > 0 {
			words = append(words, current.String())
			current.Reset()
		}
	}
	runes := []rune(s)
	for i, r := range runes {
		switch {
		case r == '_' || r == '-' || r == ' ' || r == '.':
			flush()
		case r >= 'A' && r <= 'Z':
			// A new word starts at an uppercase run's first letter, and at the
			// last letter of an uppercase run followed by a lowercase one
			// (so "HTTPServer" splits as HTTP + Server).
			if i > 0 {
				prev := runes[i-1]
				next := rune(0)
				if i+1 < len(runes) {
					next = runes[i+1]
				}
				prevUpper := prev >= 'A' && prev <= 'Z'
				nextLower := next >= 'a' && next <= 'z'
				if !prevUpper || (prevUpper && nextLower) {
					flush()
				}
			}
			current.WriteRune(r)
		default:
			current.WriteRune(r)
		}
	}
	flush()
	return words
}

func pascal(s string) string {
	parts := splitWords(s)
	var b strings.Builder
	for _, p := range parts {
		if up, ok := initialisms[strings.ToLower(p)]; ok {
			b.WriteString(up)
			continue
		}
		if p == "" {
			continue
		}
		b.WriteString(strings.ToUpper(p[:1]))
		b.WriteString(p[1:])
	}
	out := b.String()
	if renamed, ok := renamedSchemas[out]; ok {
		return renamed
	}
	return out
}

func camel(s string) string {
	p := pascal(s)
	if p == "" {
		return p
	}
	// Leading initialism stays lowercase in full: orgID -> orgID, not oRGID.
	for i, r := range p {
		if i > 0 && r >= 'a' && r <= 'z' {
			if i == 1 {
				return strings.ToLower(p[:1]) + p[1:]
			}
			return strings.ToLower(p[:i-1]) + p[i-1:]
		}
	}
	return strings.ToLower(p)
}

// goDoc renders text as a Go doc comment at the given indent.
func goDoc(indent, name, text string) string {
	text = strings.TrimSpace(text)
	if text == "" {
		return ""
	}
	var b strings.Builder
	first := true
	for _, para := range strings.Split(text, "\n\n") {
		if !first {
			b.WriteString(indent + "//\n")
		}
		for _, line := range wrap(strings.Join(strings.Fields(para), " "), 72-len(indent)) {
			prefix := ""
			if first && name != "" {
				prefix = name + " "
				name = ""
			}
			b.WriteString(indent + "// " + prefix + line + "\n")
			first = false
		}
		first = false
	}
	return b.String()
}

func wrap(text string, width int) []string {
	words := strings.Fields(text)
	if len(words) == 0 {
		return nil
	}
	var out []string
	line := ""
	for _, w := range words {
		if line != "" && len(line)+1+len(w) > width {
			out = append(out, line)
			line = w
		} else if line == "" {
			line = w
		} else {
			line += " " + w
		}
	}
	if line != "" {
		out = append(out, line)
	}
	return out
}

func sortedNames[V any](m map[string]V) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// ---------------------------------------------------------------------------
// Schema analysis
// ---------------------------------------------------------------------------

// schemaNode is the subset of JSON Schema this surface actually uses.
type schemaNode struct {
	Ref         string                 `json:"$ref"`
	Type        any                    `json:"type"`
	Format      string                 `json:"format"`
	Enum        []any                  `json:"enum"`
	Items       *schemaNode            `json:"items"`
	Properties  map[string]*schemaNode `json:"properties"`
	Required    []string               `json:"required"`
	AllOf       []*schemaNode          `json:"allOf"`
	OneOf       []*schemaNode          `json:"oneOf"`
	AnyOf       []*schemaNode          `json:"anyOf"`
	Description string                 `json:"description"`

	propOrder []string
}

func parseSchema(raw json.RawMessage) *schemaNode {
	if len(raw) == 0 {
		return nil
	}
	var n schemaNode
	if err := json.Unmarshal(raw, &n); err != nil {
		return nil
	}
	var holder struct {
		Properties json.RawMessage `json:"properties"`
	}
	if err := json.Unmarshal(raw, &holder); err == nil && len(holder.Properties) > 0 {
		n.propOrder = orderedKeys(holder.Properties)
	}
	return &n
}

// propNames lists a node's property names.
//
// parseSchema records declaration order only for a schema read from the top
// level of components.schemas; a node reached as a nested allOf/oneOf member is
// decoded straight into schemaNode and has none. Falling back to the map's
// sorted keys is what stops those members' fields being silently DROPPED — the
// bug this helper exists to prevent lost provisioning_token from
// CreateScimTokenResponse, whose only field is declared in an inline allOf
// member, and a dropped field on a one-time secret is unrecoverable.
func propNames(n *schemaNode) []string {
	if n == nil {
		return nil
	}
	if len(n.propOrder) > 0 {
		return n.propOrder
	}
	return sortedNames(n.Properties)
}

func schemaByName(name string) *schemaNode {
	raw, ok := schemas[name]
	if !ok {
		return nil
	}
	return parseSchema(raw)
}

func refName(ref string) string {
	i := strings.LastIndex(ref, "/")
	return ref[i+1:]
}

func (n *schemaNode) typeName() string {
	switch t := n.Type.(type) {
	case string:
		return t
	case []any:
		for _, v := range t {
			if s, ok := v.(string); ok && s != "null" {
				return s
			}
		}
	}
	return ""
}

func (n *schemaNode) isNullable() bool {
	if t, ok := n.Type.([]any); ok {
		for _, v := range t {
			if s, ok := v.(string); ok && s == "null" {
				return true
			}
		}
	}
	return false
}

// nullableRef detects {oneOf: [{type: null}, {$ref: X}]} — utoipa's
// optional-enum shape.
func (n *schemaNode) nullableRef() string {
	if len(n.OneOf) != 2 {
		return ""
	}
	nulls, ref := 0, ""
	for _, v := range n.OneOf {
		if v.typeName() == "null" && v.Ref == "" {
			nulls++
		}
		if v.Ref != "" {
			ref = refName(v.Ref)
		}
	}
	if nulls == 1 && ref != "" {
		return ref
	}
	return ""
}

// goType is the Go type for a schema, without optionality applied.
func goType(n *schemaNode) string {
	if n == nil {
		return "any"
	}
	if n.Ref != "" {
		return pascal(refName(n.Ref))
	}
	if inner := n.nullableRef(); inner != "" {
		return "*" + pascal(inner)
	}
	if len(n.OneOf) > 0 || len(n.AnyOf) > 0 {
		return "any"
	}
	switch n.typeName() {
	case "string":
		if n.Format == "uuid" {
			return "uuid.UUID"
		}
		if len(n.Enum) > 0 {
			return "string"
		}
		return "string"
	case "integer":
		if n.Format == "int64" {
			return "int64"
		}
		return "int"
	case "number":
		return "float64"
	case "boolean":
		return "bool"
	case "array":
		return "[]" + goType(n.Items)
	case "object":
		return "map[string]any"
	}
	return "any"
}

// flatten resolves allOf into one property set, preserving declaration order.
func flatten(name string) (props map[string]*schemaNode, order []string, required map[string]bool, desc string) {
	props = map[string]*schemaNode{}
	required = map[string]bool{}
	seen := map[string]bool{}

	var absorb func(n *schemaNode)
	absorb = func(n *schemaNode) {
		if n == nil {
			return
		}
		if n.Ref != "" {
			absorb(schemaByName(refName(n.Ref)))
			return
		}
		for _, p := range propNames(n) {
			if !seen[p] {
				seen[p] = true
				order = append(order, p)
			}
			props[p] = n.Properties[p]
		}
		for _, r := range n.Required {
			required[r] = true
		}
		for _, sub := range n.AllOf {
			absorb(sub)
		}
	}

	top := schemaByName(name)
	if top != nil {
		desc = top.Description
	}
	absorb(top)
	sort.Strings(order)
	return props, order, required, desc
}

// unionArm is one variant of an internally-tagged union.
type unionArm struct {
	Value string
	Props map[string]*schemaNode
	Order []string
	Req   map[string]bool
}

// extVariant is one branch of an externally-tagged oneOf: the JSON key that
// tags it (e.g. "dns") and the schema of that key's value.
type extVariant struct {
	Tag  string
	Node *schemaNode
}

// externallyTaggedUnion detects an EXTERNALLY tagged oneOf — CONTRACT §27.13
// S-7's SubjectAltName is the one instance in the registry today:
// {"dns": "…"} | {"ip": "…"}, with no shared discriminator field for
// discriminated() to find (contract 1.51 re-vendor note: the generator
// previously fell through to emitStruct/flatten for this shape, which walks
// only Properties/AllOf and never OneOf, so it silently produced a struct
// with NO fields — one that compiles, serializes as {}, and that the server
// refuses on every "Server" certificate request, forever).
//
// A branch qualifies when it is a single object schema (no $ref, no nested
// allOf) with exactly one required property that is also its only property:
// the property name IS the tag. Anything else (a $ref branch, a branch with
// more than one property, two branches naming the same tag) returns false
// rather than guess — a case this narrow detector cannot describe correctly
// should fall through to being reported, not silently mis-rendered.
func externallyTaggedUnion(n *schemaNode) ([]extVariant, bool) {
	if n == nil || len(n.OneOf) < 2 {
		return nil, false
	}
	var variants []extVariant
	seen := map[string]bool{}
	for _, v := range n.OneOf {
		if v.Ref != "" || len(v.AllOf) > 0 {
			return nil, false
		}
		if v.typeName() != "object" && v.typeName() != "" {
			return nil, false
		}
		if len(v.Required) != 1 || len(v.Properties) != 1 {
			return nil, false
		}
		tag := v.Required[0]
		prop, ok := v.Properties[tag]
		if !ok || seen[tag] {
			return nil, false
		}
		seen[tag] = true
		variants = append(variants, extVariant{Tag: tag, Node: prop})
	}
	sort.Slice(variants, func(i, j int) bool { return variants[i].Tag < variants[j].Tag })
	return variants, true
}

// emitExternallyTaggedUnion renders an externally-tagged oneOf. Go has no sum
// type, so the honest rendering is one optional pointer field per branch: the
// JSON encoder then emits exactly the branch that is set and omits the
// other(s) — {"dns": "…"} or {"ip": "…"}, never {} (the defect this fixes)
// and never both at once in anything built through the New<Type><Tag>
// constructors this also emits.
func emitExternallyTaggedUnion(b *strings.Builder, typeName string, node *schemaNode, variants []extVariant) {
	var tagged []string
	for _, v := range variants {
		tagged = append(tagged, fmt.Sprintf("{%q: …}", v.Tag))
	}
	desc := node.Description
	if desc == "" {
		desc = fmt.Sprintf("is an externally-tagged union: exactly one of %s.", strings.Join(tagged, " or "))
	} else {
		desc = lowerFirstSentence(desc)
	}
	desc += "\n\nGo has no sum type. Exactly one field below is meant to be set at a " +
		"time, and the JSON encoding is externally tagged by whichever field's key " +
		"is present on the wire — " + strings.Join(tagged, ", ") + " — never an " +
		"empty object. Build a value with the New" + typeName +
		"<Tag> constructor for the branch you want rather than the struct literal, " +
		"which this type cannot stop you from setting more than one field on."
	b.WriteString(goDoc("", typeName, desc))
	b.WriteString(fmt.Sprintf("type %s struct {\n", typeName))
	for _, v := range variants {
		emitField(b, v.Tag, v.Node, false, false, false, false, false)
	}
	b.WriteString("}\n\n")
	for _, v := range variants {
		goName := pascal(v.Tag)
		fieldType := goType(v.Node)
		b.WriteString(goDoc("", "New"+typeName+goName, fmt.Sprintf("builds a %s naming its %q branch.", typeName, v.Tag)))
		b.WriteString(fmt.Sprintf(
			"func New%s%s(%s %s) %s {\n\treturn %s{%s: &%s}\n}\n\n",
			typeName, goName, v.Tag, fieldType, typeName, typeName, goName, v.Tag,
		))
	}
}

// discriminated detects an internally-tagged union and returns its tag and arms.
func discriminated(n *schemaNode) (string, []unionArm, bool) {
	if n == nil || len(n.OneOf) < 2 {
		return "", nil, false
	}
	tag := ""
	var arms []unionArm
	for _, variant := range n.OneOf {
		parts := variant.AllOf
		if len(parts) == 0 {
			parts = []*schemaNode{variant}
		}
		arm := unionArm{Props: map[string]*schemaNode{}, Req: map[string]bool{}}
		value := ""
		for _, part := range parts {
			if part.Ref != "" {
				p, order, req, _ := flatten(refName(part.Ref))
				for k, v := range p {
					arm.Props[k] = v
				}
				arm.Order = append(arm.Order, order...)
				for k := range req {
					arm.Req[k] = true
				}
				continue
			}
			for _, name := range propNames(part) {
				prop := part.Properties[name]
				if prop.typeName() == "string" && len(prop.Enum) == 1 {
					if s, ok := prop.Enum[0].(string); ok {
						if tag != "" && tag != name {
							return "", nil, false
						}
						tag, value = name, s
						continue
					}
				}
				arm.Props[name] = prop
				arm.Order = append(arm.Order, name)
				for _, r := range part.Required {
					if r == name {
						arm.Req[name] = true
					}
				}
			}
		}
		if value == "" {
			return "", nil, false
		}
		arm.Value = value
		arms = append(arms, arm)
	}
	return tag, arms, true
}

// nestedSecretSchemas are the schemas that hold secrets and travel inside other
// bodies (CONTRACT §5.2 rule 4). They are written by hand, each with a wire
// method answering its <name>Wire type, and are not emitted here: a generated
// struct would let a caller build both forms of one, or half of one.
var nestedSecretSchemas = map[string]bool{"FactorProof": true}

// sensitiveFields maps a schema name to the fields the registry marks secret.
// A schema holding a nested secret schema gets an entry under "", which names no
// field and gives it the wire twin that unwraps the nested one.
func sensitiveFields() map[string]map[string]bool {
	out := map[string]map[string]bool{}
	add := func(schema string, fields []string) {
		if schema == "" || len(fields) == 0 {
			return
		}
		key := strings.TrimPrefix(schema, "[]")
		if out[key] == nil {
			out[key] = map[string]bool{}
		}
		for _, f := range fields {
			out[key][f] = true
		}
	}
	for _, ns := range reg.Namespaces {
		for _, op := range ns.Operations {
			add(op.RequestSchema, op.SensitiveRequestFields)
			add(op.Response.Schema, op.SensitiveResponseFields)
		}
	}
	for _, name := range schemaClosure() {
		node := schemaByName(name)
		if node == nil {
			continue
		}
		for _, property := range node.Properties {
			if nestedSecretSchemas[strings.TrimPrefix(goType(property), "*")] {
				add(name, []string{""})
			}
		}
	}
	return out
}

// sparseSchemas are the request bodies of a sparse update (§27.4 rule 5): what
// is absent is left unchanged. Read from the registry's update_style, like
// replacementSchemas — "every field is optional" is also true of a body that
// updates nothing (parse_sp_metadata).
func sparseSchemas() map[string]bool {
	out := map[string]bool{}
	for _, ns := range reg.Namespaces {
		for _, op := range ns.Operations {
			if op.UpdateStyle == "sparse" && op.RequestSchema != "" {
				out[strings.TrimPrefix(op.RequestSchema, "[]")] = true
			}
		}
	}
	return out
}

// replacementSchemas are the request bodies whose PUT replaces rather than
// patches (§27.4 rule 5). Read from the registry's update_style rather than
// inferred from "every field is required", which is also true of most response
// types and would scatter constructors across the whole model file.
func replacementSchemas() map[string]bool {
	out := map[string]bool{}
	for _, ns := range reg.Namespaces {
		for _, op := range ns.Operations {
			if op.UpdateStyle == "replace" && op.RequestSchema != "" {
				out[strings.TrimPrefix(op.RequestSchema, "[]")] = true
			}
		}
	}
	return out
}

// requestSchemas are the schemas that travel outbound, and so need a wire twin
// when they carry a secret.
func requestSchemas() map[string]bool {
	out := map[string]bool{}
	for _, ns := range reg.Namespaces {
		for _, op := range ns.Operations {
			if op.RequestSchema != "" {
				out[strings.TrimPrefix(op.RequestSchema, "[]")] = true
			}
		}
	}
	return out
}

// schemaClosure is every schema reachable from an operation, transitively.
func schemaClosure() []string {
	seeds := map[string]bool{}
	for _, ns := range reg.Namespaces {
		for _, op := range ns.Operations {
			if op.RequestSchema != "" {
				seeds[strings.TrimPrefix(op.RequestSchema, "[]")] = true
			}
			if op.Response.Schema != "" {
				seeds[strings.TrimPrefix(op.Response.Schema, "[]")] = true
			}
		}
	}

	var refsIn func(raw json.RawMessage, found map[string]bool)
	refsIn = func(raw json.RawMessage, found map[string]bool) {
		var node any
		if err := json.Unmarshal(raw, &node); err != nil {
			return
		}
		var walk func(v any)
		walk = func(v any) {
			switch t := v.(type) {
			case map[string]any:
				for k, val := range t {
					if k == "$ref" {
						if s, ok := val.(string); ok {
							found[refName(s)] = true
						}
						continue
					}
					walk(val)
				}
			case []any:
				for _, item := range t {
					walk(item)
				}
			}
		}
		walk(node)
	}

	seen := map[string]bool{}
	frontier := sortedNames(seeds)
	for len(frontier) > 0 {
		name := frontier[len(frontier)-1]
		frontier = frontier[:len(frontier)-1]
		if seen[name] {
			continue
		}
		raw, ok := schemas[name]
		if !ok {
			continue
		}
		seen[name] = true
		found := map[string]bool{}
		refsIn(raw, found)
		for _, f := range sortedNames(found) {
			if !seen[f] {
				frontier = append(frontier, f)
			}
		}
	}
	return sortedNames(seen)
}

// ---------------------------------------------------------------------------
// Models
// ---------------------------------------------------------------------------

const modelsHeader = `// Request and response types for the CONTRACT §27 management surface.
//
// Three shapes recur and are worth knowing before reading:
//
//   - Sparse update bodies. Every field is a pointer with omitempty, so a field
//     you leave nil is ABSENT from the wire body rather than sent as null — a
//     body carrying one field changes one field (§27.4 rule 5). A list is a
//     slice with omitzero: nil is absent, and a non-nil empty slice is sent as
//     [], which is how a sparse update clears one.
//   - Replacement bodies. SetOrgSettings, the organization email config,
//     WebauthnAttestationPolicy and SetMtlsTrustAnchor have required fields,
//     because a PUT on those routes replaces rather than patches. Each has a
//     New… constructor taking every required field, so "I forgot one" is a
//     compile error at the call site rather than a silent zero value.
//   - Types carrying a secret. These hold a Sensitive, whose MarshalJSON emits
//     "[SENSITIVE]" — so a request type carrying one also has an unexported
//     wire twin and a toWire method. That is the single place a §27 secret is
//     unwrapped for the socket (§7 rule 4).

`

func emitModels() string {
	secrets := sensitiveFields()
	outbound := requestSchemas()
	replacements := replacementSchemas()
	sparseBodies := sparseSchemas()
	projections := projectionMap(reg)
	var b strings.Builder
	refusing := false

	for _, name := range schemaClosure() {
		node := schemaByName(name)
		if node == nil || nestedSecretSchemas[name] {
			continue
		}
		typeName := pascal(name)

		if len(node.Enum) > 0 && node.typeName() == "string" {
			emitEnum(&b, typeName, node)
			continue
		}
		if tag, arms, ok := discriminated(node); ok {
			emitUnion(&b, typeName, node, tag, arms)
			if sendRefusesUnknownTag[name] {
				emitRefuseUnknownTag(&b, typeName, tag, arms)
				refusing = true
			}
			continue
		}
		if variants, ok := externallyTaggedUnion(node); ok {
			emitExternallyTaggedUnion(&b, typeName, node, variants)
			continue
		}
		emitStruct(&b, typeName, name, secrets[name], outbound[name], sparseBodies[name], replacements[name], projections[name])
	}

	var head strings.Builder
	head.WriteString(banner)
	head.WriteString(modelsHeader)
	head.WriteString("package axiam\n\nimport (\n")
	if refusing {
		head.WriteString("\t\"encoding/json\"\n\t\"fmt\"\n\n")
	}
	head.WriteString("\t\"github.com/google/uuid\"\n)\n\n")
	return head.String() + b.String()
}

func emitEnum(b *strings.Builder, typeName string, node *schemaNode) {
	desc := node.Description
	if desc == "" {
		desc = fmt.Sprintf("is a %s value from the server's schema.", typeName)
	} else {
		desc = lowerFirstSentence(desc)
	}
	b.WriteString(goDoc("", typeName, desc))
	b.WriteString(fmt.Sprintf("type %s string\n\n", typeName))
	// CONTRACT §27.11 rule 1 wants an OPEN enum, and `type X string` already is
	// one: a value the constants below do not name still decodes, still
	// round-trips, and still compares. The comment is here because that is a
	// property a reader has to be told about — the constant block reads like an
	// exhaustive set, and a switch written against it needs a default arm.
	b.WriteString(fmt.Sprintf(
		"// The %s values the server defines. The type is a plain string, so a value\n"+
			"// this SDK's copy of the spec does not list still decodes rather than\n"+
			"// failing the response it arrived in (CONTRACT §27.11 rule 1) — a switch\n"+
			"// over these constants needs a default arm.\nconst (\n", typeName))
	for _, v := range node.Enum {
		s, ok := v.(string)
		if !ok {
			continue
		}
		b.WriteString(fmt.Sprintf("\t%s%s %s = %q\n", typeName, pascal(enumConstName(s)), typeName, s))
	}
	b.WriteString(")\n\n")
}

// enumConstName is the part of an enum value a constant is named after. Most
// values are already identifiers; a URI-valued one (SsfEventType's
// https://schemas.openid.net/secevent/caep/event-type/session-revoked) is named
// after its last path segment, so the constant reads SsfEventTypeSessionRevoked
// while the wire value stays the full URI.
func enumConstName(value string) string {
	if strings.Contains(value, "://") {
		trimmed := strings.TrimRight(value, "/")
		if i := strings.LastIndex(trimmed, "/"); i >= 0 {
			return trimmed[i+1:]
		}
	}
	return value
}

// emitUnion renders an internally-tagged union as one struct.
//
// Go has no sum type, so the honest rendering is the tag plus every arm's
// fields as pointers, documented with which are present for which tag value. An
// interface would force a type switch on a shape the server describes with one
// string, and would not round-trip through encoding/json without a hand-written
// UnmarshalJSON per union.
func emitUnion(b *strings.Builder, typeName string, node *schemaNode, tag string, arms []unionArm) {
	desc := node.Description
	if desc == "" {
		desc = fmt.Sprintf("is a union discriminated by %s.", tag)
	} else {
		desc = lowerFirstSentence(desc)
	}
	var which []string
	merged := map[string]*schemaNode{}
	var order []string
	seen := map[string]bool{}
	for _, arm := range arms {
		var present []string
		for _, f := range arm.Order {
			if !seen[f] {
				seen[f] = true
				order = append(order, f)
			}
			merged[f] = arm.Props[f]
			present = append(present, f)
		}
		sort.Strings(present)
		if len(present) == 0 {
			which = append(which, fmt.Sprintf("%s=%q carries no further fields.", tag, arm.Value))
		} else {
			which = append(which, fmt.Sprintf("%s=%q carries %s.", tag, arm.Value, strings.Join(present, ", ")))
		}
	}
	sort.Strings(order)

	desc += "\n\nGo has no sum type, so every arm's fields live on this one struct as " +
		"pointers and " + tag + " says which are set: " + strings.Join(which, " ") +
		" A field belonging to another arm is nil."
	b.WriteString(goDoc("", typeName, desc))
	b.WriteString(fmt.Sprintf("type %s struct {\n", typeName))
	b.WriteString(goDoc("\t", pascal(tag), "is the discriminator: it says which of the fields below are set."))
	b.WriteString(fmt.Sprintf("\t%s string `json:%q`\n", pascal(tag), tag))
	for _, f := range order {
		emitField(b, f, merged[f], false, false, false, false, false)
	}
	b.WriteString("}\n\n")
}

// sendRefusesUnknownTag are the schemas of internally-tagged unions whose unknown tag must
// decode but MUST NOT be sent (CONTRACT §31.2). Decoding is already open — the
// tag is a plain string — so what these need is a refusal on the REQUEST path
// of a tag this SDK's copy of the spec does not list, rather than echoing back
// to the server a shape it has no fields for.
//
// The refusal lives on an unexported wire type, not on the public one:
// rendering a response that carries an unknown arm — json.Marshal for a log
// line — must never fail (contract 1.59, §34.2 P12.2).
var sendRefusesUnknownTag = map[string]bool{
	"ScimTargetAuth":  true,
	"ScimTargetScope": true,
}

// refusingWireType is the unexported outbound type of a sendRefusesUnknownTag
// union, or "" when node is not one.
func refusingWireType(node *schemaNode) string {
	if node == nil || node.Ref == "" || !sendRefusesUnknownTag[refName(node.Ref)] {
		return ""
	}
	return camel(pascal(refName(node.Ref))) + "Wire"
}

// emitRefuseUnknownTag renders the wire type and the MarshalJSON that enforce
// sendRefusesUnknownTag.
func emitRefuseUnknownTag(b *strings.Builder, typeName, tag string, arms []unionArm) {
	values := make([]string, 0, len(arms))
	for _, arm := range arms {
		values = append(values, fmt.Sprintf("%q", arm.Value))
	}
	wire := camel(typeName) + "Wire"
	b.WriteString(goDoc("", wire,
		fmt.Sprintf("is the outbound form of %s, the one a request body carries. "+
			"An unknown %s still decodes (CONTRACT §27.13) and a %s always renders — "+
			"for a log line, as its declared members (§34.2 P12.1, P12.2) — but it "+
			"MUST NOT be sent (§31.2): this SDK has no fields for that arm, so whatever "+
			"it sent would not be what the server described. Its MarshalJSON refuses "+
			"it, so the request is refused locally and nothing reaches the network.",
			typeName, tag, typeName)))
	fmt.Fprintf(b, "type %s %s\n\n", wire, typeName)
	b.WriteString(goDoc("", "MarshalJSON",
		fmt.Sprintf("encodes a %s whose %s this SDK knows, and refuses any other.", typeName, tag)))
	fmt.Fprintf(b, "func (v %s) MarshalJSON() ([]byte, error) {\n", wire)
	fmt.Fprintf(b, "\tswitch v.%s {\n\tcase %s:\n\tdefault:\n", pascal(tag), strings.Join(values, ", "))
	fmt.Fprintf(b,
		"\t\treturn nil, fmt.Errorf(\"axiam: %s %s %%q is not one this SDK knows; it decodes but cannot be sent (CONTRACT §31.2)\", v.%s)\n\t}\n",
		typeName, tag, pascal(tag))
	fmt.Fprintf(b, "\treturn json.Marshal(%s(v))\n}\n\n", typeName)
}

func lowerFirstSentence(s string) string {
	s = strings.TrimSpace(strings.ReplaceAll(s, "\n", " "))
	if s == "" {
		return s
	}
	return s
}

// sendableEmptyListFields are the optional lists of a body that is NOT sparse
// (it has required members, so it is a replacement) whose empty value is still
// a statement of its own, keyed by schema name. SsfStreamInput.events_requested
// (§32.2, contract 1.61): absent resets the stream to every event of
// events_allowed, [] is stored as the receiver's "none", a list is stored as
// given. omitempty would drop the [] and turn "none" into "all", so the field is
// generated with omitzero: nil is absent, a non-nil empty slice is sent as [].
//
// TokenExchangeTrustRequest.allowed_client_ids: absent keeps the stored list,
// [] lifts the restriction. WebauthnAttestationPolicy.allowed_aaguids: absent
// admits every authenticator, [] admits none.
var sendableEmptyListFields = map[string]map[string]bool{
	"SsfStreamInput":            {"events_requested": true},
	"TokenExchangeTrustRequest": {"allowed_client_ids": true},
	"WebauthnAttestationPolicy": {"allowed_aaguids": true},
}

// stepUpOps are the operations whose registry request_body is `untyped` because
// the spec's body is the nullable StepUpRequest {current_password} (CONTRACT
// §5.2 rule 4, §27.16 (d)). The SDK exposes an OPTIONAL current_password
// (*Sensitive) instead of a raw body: nil sends no body and no Content-Type, a
// value sends exactly {"current_password": "..."}. An override here, not a hand
// edit of the output, so -check keeps it.
var stepUpOps = map[string]bool{
	"users.delete_mfa_method": true,
	"users.reset_mfa":         true,
}

// untypedStringFields lists the request members whose openapi.json format is
// `uuid` but that an SDK models as a plain string (CONTRACT §27.11 rule 5,
// contract 1.62): a UUID-typed member makes a malformed value unrepresentable,
// which is a client-side judgement of the value however it is spelled, and the
// server's 400 for it is the caller's to see. The RESPONSE member
// (Certificate.UserID) stays a uuid.UUID. A name list, not a schema rule,
// because every other uuid-formatted request member stays typed.
var untypedStringFields = map[string]map[string]bool{
	"CreateCertificateRequest":  {"user_id": true},
	"SignCertificateCsrRequest": {"user_id": true},
}

// sendableEmptyList reports whether a field of type typ on a SPARSE request
// body is a list that must be able to travel as []: in a sparse body a present
// list replaces the stored one whole and an absent one leaves it unchanged, so
// "clear it" is a present empty list, which omitempty would silently drop
// (§27.4 rule 5, §30.2). omitzero omits only the nil slice — absent,
// unchanged — and sends a non-nil empty one as [].
func sendableEmptyList(typ string, required, sparseRequest bool) bool {
	return sparseRequest && !required && strings.HasPrefix(typ, "[]")
}

func emitField(b *strings.Builder, name string, node *schemaNode, required, secret, explicitNull, sparseRequest, byValue bool) {
	goName := pascal(name)
	typ := goType(node)
	if secret {
		typ = "Sensitive"
	}
	tag := name
	if explicitNull {
		typ = "Nullable[" + strings.TrimPrefix(typ, "*") + "]"
		tag += ",omitzero"
	} else if sendableEmptyList(typ, required, sparseRequest) {
		tag += ",omitzero"
	} else if byValue && !required {
		tag += ",omitempty"
	} else if !required {
		if !strings.HasPrefix(typ, "*") && !strings.HasPrefix(typ, "[]") && !strings.HasPrefix(typ, "map[") {
			typ = "*" + typ
		}
		tag += ",omitempty"
	}
	desc := ""
	if node != nil {
		desc = node.Description
	}
	if desc == "" {
		desc = fmt.Sprintf("carries the server's %s field.", name)
	} else {
		desc = lowerFirstSentence(desc)
	}
	if explicitNull {
		desc += "\n\nA Nullable: absent (the zero value) is distinct from an explicit null " +
			"(IsNull, NullOf). On a request, absent is not sent and leaves the stored value " +
			"unchanged while null clears it; on a response, null is what the server sent and " +
			"absent means it sent nothing (§27.4 rule 5)."
	}
	if !explicitNull && sendableEmptyList(typ, required, sparseRequest) {
		desc += "\n\nA nil slice is absent from the request; a non-nil empty one " +
			"([]T{}) is sent as [] (§27.4 rule 5)."
	}
	if secret {
		desc += "\n\nSecret. Redacted from every fmt verb, log line and JSON rendering; " +
			"the raw value never leaves this package except on the wire."
	}
	b.WriteString(goDoc("\t", goName, desc))
	b.WriteString(fmt.Sprintf("\t%s %s `json:%q`\n", goName, typ, tag))
}

// projectionMap is schema name -> the fields a list projection adds to it.
//
// The field is populated by the list operation and is nil on get (§27.11
// rule 4): "this read does not carry it", not "there is nothing bound". The SDK
// never issues a second request to fill it in there.
func projectionMap(reg registry) map[string][]projectedField {
	out := map[string][]projectedField{}
	for _, ns := range reg.Namespaces {
		for _, op := range ns.Operations {
			if len(op.Response.ProjectedFields) == 0 || op.Response.Schema == "" {
				continue
			}
			base := strings.TrimPrefix(op.Response.Schema, "[]")
			out[base] = append(out[base], op.Response.ProjectedFields...)
		}
	}
	return out
}

// forceOptionalFields overrides "required" per schema for fields the OpenAPI
// document marks required but that an SDK MUST still treat as absent-capable
// (CONTRACT §27.13 S-10 rule 3): the three role-SIDE assignment listings
// (roles.list_users/_groups/_service_accounts) carry `inherit` as a REQUIRED
// boolean against a contract-1.51 server, but a server that PREDATES 1.51
// omits it, and the contract is explicit that absence there still means
// `true` — "An SDK MUST NOT read absent as false: that turns every
// pre-existing assignment into a non-inheritable one on the client's side of
// the wire." A plain Go `bool` cannot represent that: json.Unmarshal leaves
// an absent bool field at its zero value, false, which is exactly the wrong
// answer. Each of these three fields is therefore generated as *bool
// regardless of what the schema's "required" list says, and Inherits()
// (emitted below) is the documented way to read it.
var forceOptionalFields = map[string]map[string]bool{
	"RoleUserAssignment":           {"inherit": true},
	"RoleGroupAssignment":          {"inherit": true},
	"RoleServiceAccountAssignment": {"inherit": true},
}

// inheritDefaultTrueTypes are every schema — the three role-side listings
// above PLUS the subject-side RoleAssignment, where `inherit` was already
// optional in the schema for the same absent-means-true reason — that gets
// an Inherits() helper reading a nil *bool as true.
var inheritDefaultTrueTypes = map[string]bool{
	"RoleAssignment":               true,
	"UserRoleAssignment":           true,
	"RoleUserAssignment":           true,
	"RoleGroupAssignment":          true,
	"RoleServiceAccountAssignment": true,
}

// schemaNotes are sentences the contract asks an SDK to say about a schema and
// the spec does not.
var schemaNotes = map[string]string{
	"UserAttributeMap": "\n\nExternalID binds an account to its directory entry, so the attribute it " +
		"names must be one users cannot write on their own entry (CONTRACT §30.3 rule 11).",
	"UpdateUserRequest": "\n\nMetadata is a MERGE (RFC 7386), not a replacement: a member you give is " +
		"set, a null one is removed, the others stay (CONTRACT §27.19).",
	"AuditVerification": "\n\nOne call covers one page. Do not report the log as verified while " +
		"NextCursor is set, when SigningEnabled is false, or when Findings is not empty (CONTRACT §27.19).",
}

func emitStruct(b *strings.Builder, typeName, schemaName string, secrets map[string]bool, outbound, sparse, replacement bool, projected []projectedField) {
	props, order, required, desc := flatten(schemaName)
	for f := range forceOptionalFields[schemaName] {
		delete(required, f)
	}
	for _, add := range projected {
		if props[add.Name] != nil {
			continue
		}
		order = append(order, add.Name)
		// Always optional, whatever the sub-schema said: the whole point is that
		// `get` does not carry it.
		delete(required, add.Name)
		props[add.Name] = &schemaNode{
			Type:   add.Type,
			Format: add.Format,
			Description: "Resolved by the list projection only.\n\n" +
				"The server resolves this for a whole page in one query, so it is " +
				"populated by the List operation and is nil on Get (CONTRACT §27.11 " +
				"rule 4). Nil there means \"this read does not carry it\", not \"there is " +
				"nothing bound\" — the SDK does not issue a second request to fill it in.",
		}
	}
	if desc == "" {
		desc = fmt.Sprintf("is the %s schema from the server's OpenAPI document.", typeName)
	} else {
		desc = lowerFirstSentence(desc)
	}
	desc += schemaNotes[schemaName]
	allOptional := len(order) > 0 && len(required) == 0
	if allOptional && sparse {
		desc += "\n\nEvery field is optional, so this is a SPARSE body: what you leave nil " +
			"is left unchanged, and is omitted from the wire request entirely rather than " +
			"sent as null (§27.4 rule 5)."
		if len(explicitNullFields[schemaName]) > 0 {
			desc += " Its Nullable members are the exception that says \"clear\": absent " +
				"(the zero value) leaves the stored value, NullOf sends null and clears it."
		}
	} else if allOptional && outbound {
		// Not an update (parse_sp_metadata stores nothing): nothing is "left
		// unchanged", so the sparse wording would contradict the operation.
		desc += "\n\nEvery field is optional: what you leave nil is omitted from the wire " +
			"request entirely rather than sent as null."
	}

	b.WriteString(goDoc("", typeName, desc))
	b.WriteString(fmt.Sprintf("type %s struct {\n", typeName))
	if len(order) == 0 {
		b.WriteString("\t// The server documents no fields on this schema.\n")
	}
	for _, f := range order {
		node := props[f]
		if untypedStringFields[schemaName][f] && node != nil {
			c := *node
			c.Format = ""
			c.Description = strings.TrimRight(c.Description, "\n ") +
				"\n\nA plain string, not a uuid.UUID (CONTRACT §27.11 rule 5, contract 1.62): " +
				"the text is sent exactly as given, so a value that is not a UUID reaches the " +
				"server and its 400 is surfaced to the caller instead of being made " +
				"unrepresentable here. Nil omits the key; null is never sent."
			node = &c
		}
		emitField(b, f, node, required[f], secrets[f], explicitNullFields[schemaName][f], sparse && allOptional || sendableEmptyListFields[schemaName][f], valueOptionalFields[schemaName][f])
	}
	b.WriteString("}\n\n")

	if inheritDefaultTrueTypes[typeName] {
		b.WriteString(goDoc("", "Inherits", fmt.Sprintf(
			"reports whether this %s reaches the descendants of its ResourceID "+
				"(CONTRACT §27.13 S-10 rule 3) — true when Inherit is nil, exactly "+
				"as a server that predates contract 1.51, or an assignment written "+
				"before the field existed, means by omitting it. It is the only "+
				"correct way to read Inherit: a plain `if *r.Inherit` panics on a "+
				"nil pointer, and reading the pointer's zero value would read "+
				"absence as false, which is the CONTRACT §27.13 S-10 rule 3 defect "+
				"this type exists to avoid.", typeName)))
		b.WriteString(fmt.Sprintf("func (r %s) Inherits() bool {\n\treturn r.Inherit == nil || *r.Inherit\n}\n\n", typeName))
	}

	// A replacement body gets a constructor naming every required field.
	//
	// §27.9 asks that a replacement type "does not compile with a field
	// omitted". Go cannot express that on a struct — a keyed literal may always
	// leave fields at their zero value — so the strongest available guarantee is
	// a constructor that takes every one of them: forgetting a field is then a
	// compile error at the call site, and the documented way to build the body
	// is the way that cannot be half-filled.
	if replacement && len(order) > 0 {
		emitConstructor(b, typeName, props, order, required, secrets)
	}

	if len(secrets) > 0 && outbound {
		emitWireTwin(b, typeName, schemaName, props, order, required, secrets, sparse && allOptional)
	} else if outbound {
		for _, f := range order {
			if refusingWireType(props[f]) != "" {
				panic("an outbound " + typeName + " carries a union whose unknown arm must be refused, but has no wire twin to refuse it on")
			}
		}
	}
}

func emitConstructor(b *strings.Builder, typeName string, props map[string]*schemaNode, order []string, required map[string]bool, secrets map[string]bool) {
	var args, assigns []string
	var optional []string
	for _, f := range order {
		if !required[f] {
			optional = append(optional, pascal(f))
			continue
		}
		typ := goType(props[f])
		if secrets[f] {
			typ = "Sensitive"
		}
		args = append(args, fmt.Sprintf("%s %s", camel(f), typ))
		assigns = append(assigns, fmt.Sprintf("%s: %s", pascal(f), camel(f)))
	}
	if len(args) == 0 {
		return
	}
	doc := fmt.Sprintf(
		"builds a %s with every field the server requires.\n\nThis body REPLACES rather "+
			"than patches (§27.4 rule 5), so what you do not carry over from a prior read is "+
			"not preserved — it is overwritten. Taking every required field as an argument is "+
			"what makes forgetting one a compile error rather than a silent zero value on the "+
			"wire.", typeName)
	if len(optional) > 0 {
		doc += fmt.Sprintf("\n\nThe optional fields (%s) stay settable on the returned value, "+
			"and are equally overwritten when omitted — read the current state first and carry "+
			"them across.", strings.Join(optional, ", "))
	}
	b.WriteString(goDoc("", "New"+typeName, doc))
	b.WriteString(fmt.Sprintf("func New%s(%s) %s {\n\treturn %s{%s}\n}\n\n",
		typeName, strings.Join(args, ", "), typeName, typeName, strings.Join(assigns, ", ")))
}

func emitWireTwin(b *strings.Builder, typeName, schemaName string, props map[string]*schemaNode, order []string, required map[string]bool, secrets map[string]bool, sparseRequest bool) {
	wire := camel(typeName) + "Wire"
	b.WriteString(fmt.Sprintf(
		"// %s is the outbound twin of %s: plain strings where the public type\n"+
			"// holds a Sensitive.\n//\n"+
			"// It exists because Sensitive.MarshalJSON emits \"[SENSITIVE]\" — marshalling\n"+
			"// the public type directly would send the placeholder to the server.\n",
		wire, typeName))
	b.WriteString(fmt.Sprintf("type %s struct {\n", wire))
	for _, f := range order {
		typ := goType(props[f])
		if secrets[f] {
			typ = "string"
		}
		if nestedSecretSchemas[strings.TrimPrefix(goType(props[f]), "*")] {
			typ = "*" + camel(strings.TrimPrefix(goType(props[f]), "*")) + "Wire"
		}
		if w := refusingWireType(props[f]); w != "" {
			if !required[f] || explicitNullFields[schemaName][f] {
				panic("an optional refusing union is not supported: " + typeName + "." + f)
			}
			typ = w
		}
		tag := f
		if explicitNullFields[schemaName][f] {
			typ = "Nullable[" + strings.TrimPrefix(typ, "*") + "]"
			tag += ",omitzero"
		} else if sendableEmptyList(typ, required[f], sparseRequest || sendableEmptyListFields[schemaName][f]) {
			tag += ",omitzero"
		} else if !required[f] {
			if !strings.HasPrefix(typ, "*") && !strings.HasPrefix(typ, "[]") && !strings.HasPrefix(typ, "map[") {
				typ = "*" + typ
			}
			tag += ",omitempty"
		}
		b.WriteString(fmt.Sprintf("\t%s %s `json:%q`\n", pascal(f), typ, tag))
	}
	b.WriteString("}\n\n")

	b.WriteString(fmt.Sprintf(
		"// toWire unwraps the secret fields of a %s for the socket.\n//\n"+
			"// One of the few places a §27 secret is unwrapped, so \"put a secret on the\n"+
			"// wire\" stays a greppable call rather than fourteen (§7 rule 4).\n",
		typeName))
	b.WriteString(fmt.Sprintf("func (v %s) toWire() %s {\n\treturn %s{\n", typeName, wire, wire))
	for _, f := range order {
		if secrets[f] {
			if required[f] {
				b.WriteString(fmt.Sprintf("\t\t%s: v.%s.expose(),\n", pascal(f), pascal(f)))
			} else {
				b.WriteString(fmt.Sprintf("\t\t%s: exposeOptional(v.%s),\n", pascal(f), pascal(f)))
			}
			continue
		}
		if nestedSecretSchemas[strings.TrimPrefix(goType(props[f]), "*")] {
			b.WriteString(fmt.Sprintf("\t\t%s: v.%s.wire(),\n", pascal(f), pascal(f)))
			continue
		}
		if w := refusingWireType(props[f]); w != "" {
			b.WriteString(fmt.Sprintf("\t\t%s: %s(v.%s),\n", pascal(f), w, pascal(f)))
			continue
		}
		b.WriteString(fmt.Sprintf("\t\t%s: v.%s,\n", pascal(f), pascal(f)))
	}
	b.WriteString("\t}\n}\n\n")
}

// ---------------------------------------------------------------------------
// Namespace handles
// ---------------------------------------------------------------------------

// implicitParams reports which of an operation's path params default from the
// client (§27.4 rule 3).
func implicitParams(ns string, op operation) map[string]bool {
	out := map[string]bool{}
	for _, p := range op.PathParams {
		if p.Name == "org_id" {
			out["org_id"] = true
		}
		if p.Name == "tenant_id" && implicitTenantNamespaces[ns] {
			out["tenant_id"] = true
		}
	}
	return out
}

// splitQuery divides an operation's query parameters into the required and
// optional ones that become METHOD ARGUMENTS.
//
// offset and limit have always come from PageRequest. search joins them on
// paginated operations (CONTRACT §27.4 rule 4): the term is part of which page
// this is, and putting it on the page request rather than on each of the twenty
// generated List methods is what makes collectPages carry it across the whole
// walk instead of filtering only the first request.
//
// The op.Paginated guard matters. A NON-paginated operation that grew a search
// parameter would have no PageRequest to carry it, so it keeps its own
// argument — none exists in the registry today, and this is what keeps that
// from silently dropping the parameter if one ever does.
func splitQuery(op operation) (req, opt []param) {
	for _, q := range op.QueryParams {
		if q.Name == "offset" || q.Name == "limit" {
			continue
		}
		if q.Name == "search" && op.Paginated {
			continue
		}
		if q.Required {
			req = append(req, q)
		} else {
			opt = append(opt, q)
		}
	}
	return req, opt
}

func filterTypeName(ns, opName string, opt []param) string {
	if len(opt) <= 2 {
		return ""
	}
	return pascal(ns) + pascal(opName) + "Filter"
}

// arg is one caller-facing parameter of a generated method.
type arg struct {
	name string
	typ  string
}

func operationArgs(ns, opName string, op operation) []arg {
	implicit := implicitParams(ns, op)
	var args []arg
	for _, p := range op.PathParams {
		if implicit[p.Name] {
			continue
		}
		typ := "string"
		if p.Format == "uuid" {
			typ = "uuid.UUID"
		}
		args = append(args, arg{camel(p.Name), typ})
	}
	reqQ, optQ := splitQuery(op)
	for _, q := range reqQ {
		if isRequiredInteger(q) {
			args = append(args, arg{camel(q.Name), "int64"})
			continue
		}
		args = append(args, arg{camel(q.Name), "string"})
	}
	if op.RequestBody == "schema" {
		args = append(args, arg{"body", pascal(op.RequestSchema)})
	} else if stepUpOps[ns+"."+opName] {
		args = append(args, arg{"currentPassword", "*Sensitive"}, arg{"proof", "...ChangeProof"})
	} else if op.RequestBody == "untyped" {
		args = append(args, arg{"body", "any"})
	}
	if f := filterTypeName(ns, opName, optQ); f != "" {
		args = append(args, arg{"filter", f})
	} else {
		for _, q := range optQ {
			args = append(args, arg{camel(q.Name), "string"})
		}
	}
	if op.Paginated {
		args = append(args, arg{"page", "PageRequest"})
	}
	return args
}

func responseType(op operation) string {
	switch op.Response.Kind {
	case "none":
		return ""
	case "bytes":
		return "[]byte"
	case "array":
		return "[]" + pascal(op.Response.Schema)
	case "page":
		return "Page[" + pascal(op.Response.Schema) + "]"
	}
	return pascal(op.Response.Schema)
}

func operationDoc(method, canonical string, op operation) string {
	text := fmt.Sprintf("issues %s %s.", op.Method, op.Path)
	if op.Response.Kind == "bytes" {
		text += "\n\nReturns the body exactly as received. It is personal or audit data: do not log it." +
			"\n\nThe request timeout (30s unless WithTimeout says otherwise) covers the transfer, so " +
			"a large export can need a longer one."
	}
	if canonical == "tenants.export_audit" {
		text += "\n\nThe whole trail is held in memory. For a very large one, send " + op.Method + " " +
			op.Path + " yourself and stream the answer."
	}
	if op.Authenticated != nil && !*op.Authenticated {
		text += "\n\nThis operation needs no session."
	}
	if canonical == "privacy.cancel_delete" {
		text += "\n\nThe token works once and the call is never retried."
	}
	if canonical == "privacy.download_export" {
		text += "\n\nThe link works once and the call is never retried: if the answer is lost, " +
			"request a new export."
	}
	if op.UpdateStyle == "replace" {
		text += fmt.Sprintf("\n\nThis is a REPLACEMENT, not a patch (§27.4 rule 5). The "+
			"body's required fields are New%s's arguments; an optional member you leave "+
			"unset is omitted and takes its default, not its stored value. What you do not "+
			"carry over from a prior read is not preserved — it is overwritten. Read first, "+
			"change the field you mean, send the whole thing back.",
			pascal(strings.TrimPrefix(op.RequestSchema, "[]")))
	}
	if len(op.SensitiveResponseFields) > 0 {
		text += fmt.Sprintf("\n\nReturns secret material, once. %s is returned by this call "+
			"and by no other; no later Get will return it again, and the Get projection has "+
			"no field where it was. Discarding the result destroys the credential "+
			"(§27.5 rule 3).", strings.Join(op.SensitiveResponseFields, ", "))
	}
	if note, ok := callSiteNotes[canonical]; ok {
		text += "\n\n" + note
	}
	if stepUpOps[canonical] {
		text += "\n\ncurrentPassword is the caller's own password (§5.2 rule 4, §27.16 (d)). " +
			"Pass nil to send no body at all; pass a value to send exactly " +
			"{\"current_password\": \"...\"}. The server requires it only when the account " +
			"has a confirmed factor, and answers 401 when it is wrong." +
			"\n\nproof is optional, pass at most one: factor_proof and step_up_token " +
			"(CONTRACT §5.2 rule 4, contract 1.77), needed for the caller's own account only. " +
			"An account with a second factor that gives none is refused with " +
			"*SecondFactorRequired."
	}
	if op.Method != "GET" {
		text += "\n\nNot retried on failure (§27.4 rule 8): every write on this surface is " +
			"issued exactly once, including the ones that look idempotent."
	}
	return text
}

func emitNamespace(ns string, def namespace) string {
	handle := pascal(ns) + "API"
	var b strings.Builder
	b.WriteString(banner)
	b.WriteString(goDoc("", "", fmt.Sprintf("The %s management namespace (CONTRACT §27.1).\n\n%s", ns, def.Doc)))
	b.WriteString("\npackage axiam\n\n")

	var body strings.Builder

	// Filter structs for operations with more than two optional filters.
	for _, opName := range def.order {
		op := def.Operations[opName]
		_, optQ := splitQuery(op)
		name := filterTypeName(ns, opName, optQ)
		if name == "" {
			continue
		}
		body.WriteString(goDoc("", name, fmt.Sprintf(
			"holds the optional filters for %s.%s.\n\nSix loose optional string arguments "+
				"is a call site a reader cannot check and a refactor silently reorders, so "+
				"they travel as one struct. A zero field is not sent.", ns, opName)))
		body.WriteString(fmt.Sprintf("type %s struct {\n", name))
		for _, q := range optQ {
			body.WriteString(goDoc("\t", pascal(q.Name), fmt.Sprintf("filters on %s. Empty means unset.", q.Name)))
			body.WriteString(fmt.Sprintf("\t%s string\n", pascal(q.Name)))
		}
		body.WriteString("}\n\n")
	}

	hasOrg, hasTenant := false, false
	for _, opName := range def.order {
		implicit := implicitParams(ns, def.Operations[opName])
		hasOrg = hasOrg || implicit["org_id"]
		hasTenant = hasTenant || implicit["tenant_id"]
	}

	body.WriteString(goDoc("", handle, fmt.Sprintf(
		"is the %s namespace handle.\n\n%s\n\nAcquiring one performs no I/O and allocates "+
			"nothing meaningful (§27.2 rule 1); it holds the client and cannot be "+
			"constructed without one.", ns, def.Doc)))
	body.WriteString(fmt.Sprintf("type %s struct {\n\tc *Client\n\tscope namespaceScope\n}\n\n", handle))

	if hasOrg {
		body.WriteString(goDoc("", "InOrg", fmt.Sprintf(
			"addresses a different organization than the client's own.\n\n§27.4 rule 3: the "+
				"client's organization is the default, and a platform-admin token legitimately "+
				"overrides it. Returns a new handle; the original is unchanged.")))
		body.WriteString(fmt.Sprintf(
			"func (a *%s) InOrg(orgID uuid.UUID) *%s {\n\treturn &%s{c: a.c, scope: a.scope.withOrg(orgID)}\n}\n\n",
			handle, handle, handle))
	}
	if hasTenant {
		body.WriteString(goDoc("", "ForTenant",
			"addresses a different tenant than the client's own (§27.4 rule 3).\n\nReturns a new handle; the original is unchanged."))
		body.WriteString(fmt.Sprintf(
			"func (a *%s) ForTenant(tenantID uuid.UUID) *%s {\n\treturn &%s{c: a.c, scope: a.scope.withTenant(tenantID)}\n}\n\n",
			handle, handle, handle))
	}

	for _, opName := range def.order {
		emitOperation(&body, ns, opName, def.Operations[opName], handle)
	}

	rendered := body.String()
	// Imports are derived from what was actually rendered rather than assumed,
	// so a namespace with no paths to format does not import fmt and trip the
	// unused-import compile error.
	var std []string
	std = append(std, "\"context\"")
	if strings.Contains(rendered, "fmt.Sprintf") {
		std = append(std, "\"fmt\"")
	}
	if strings.Contains(rendered, "http.Method") {
		std = append(std, "\"net/http\"")
	}
	if strings.Contains(rendered, "url.Values") || strings.Contains(rendered, "url.PathEscape") {
		std = append(std, "\"net/url\"")
	}
	if strings.Contains(rendered, "strconv.") {
		std = append(std, "\"strconv\"")
	}
	sort.Strings(std)
	imports := std
	if strings.Contains(rendered, "uuid.UUID") {
		imports = append(imports, "", "\"github.com/google/uuid\"")
	}
	b.WriteString("import (\n")
	for _, imp := range imports {
		if imp == "" {
			b.WriteString("\n")
			continue
		}
		b.WriteString("\t" + imp + "\n")
	}
	b.WriteString(")\n\n")
	b.WriteString(rendered)
	return b.String()
}

func emitOperation(b *strings.Builder, ns, opName string, op operation, handle string) {
	canonical := ns + "." + opName
	method := pascal(opName)
	implicit := implicitParams(ns, op)
	args := operationArgs(ns, opName, op)

	var sig []string
	sig = append(sig, "ctx context.Context")
	for _, a := range args {
		sig = append(sig, a.name+" "+a.typ)
	}

	ret := responseType(op)
	retSig := "error"
	if ret != "" {
		retSig = "(" + ret + ", error)"
	}

	// The call builder, shared by the operation and (where paginated) its
	// ListAll walker, so the path, query and body are decided in one place.
	builder := fmt.Sprintf("call%s%s", pascal(ns), method)
	// A builder can only fail where it has to resolve an implicit {org_id} or
	// {tenant_id} from the client. Everywhere else it is total, and giving it an
	// error return anyway would put an unreachable branch in every one of the
	// 190 operations — dead code that no test can honestly cover.
	fallible := len(implicit) > 0 || prechecks[canonical] != ""
	var pre strings.Builder
	route := op.Path
	fmtArgs := []string{}
	for _, p := range op.PathParams {
		if implicit[p.Name] {
			fn := "resolveOrg"
			if p.Name == "tenant_id" {
				fn = "resolveTenant"
			}
			pre.WriteString(fmt.Sprintf("\t%s, session, err := a.c.%s(a.scope, %q)\n\tif err != nil {\n\t\treturn managementCall{}, err\n\t}\n",
				camel(p.Name), fn, canonical))
			route = strings.ReplaceAll(route, "{"+p.Name+"}", "%s")
			fmtArgs = append(fmtArgs, camel(p.Name)+".String()")
			continue
		}
		route = strings.ReplaceAll(route, "{"+p.Name+"}", "%s")
		if p.Format == "uuid" {
			fmtArgs = append(fmtArgs, camel(p.Name)+".String()")
		} else {
			fmtArgs = append(fmtArgs, "url.PathEscape("+camel(p.Name)+")")
		}
	}

	reqQ, optQ := splitQuery(op)
	filter := filterTypeName(ns, opName, optQ)
	var q strings.Builder
	if op.Paginated || len(reqQ) > 0 || len(optQ) > 0 {
		q.WriteString("\tquery := url.Values{}\n")
		for _, p := range reqQ {
			if isRequiredInteger(p) {
				q.WriteString(fmt.Sprintf("\tquery.Set(%q, strconv.FormatInt(%s, 10))\n", p.Name, camel(p.Name)))
				continue
			}
			q.WriteString(fmt.Sprintf("\tquery.Set(%q, %s)\n", p.Name, camel(p.Name)))
		}
		for _, p := range optQ {
			src := camel(p.Name)
			if filter != "" {
				src = "filter." + pascal(p.Name)
			}
			q.WriteString(fmt.Sprintf("\tif %s != \"\" {\n\t\tquery.Set(%q, %s)\n\t}\n", src, p.Name, src))
		}
		if op.Paginated {
			q.WriteString("\tquery = pageQuery(page, query)\n")
		}
	}

	bodyExpr := "nil"
	if op.RequestBody == "schema" {
		if hasSecretRequest(op.RequestSchema) {
			bodyExpr = "body.toWire()"
		} else {
			bodyExpr = "body"
		}
	} else if stepUpOps[canonical] {
		bodyExpr = "stepUpBody(currentPassword, proof...)"
	} else if op.RequestBody == "untyped" {
		bodyExpr = "body"
	}

	// Builder signature mirrors the operation's, minus ctx.
	var bsig []string
	for _, a := range args {
		bsig = append(bsig, a.name+" "+a.typ)
	}
	b.WriteString(fmt.Sprintf("// %s builds the %s call. Shared by the operation and its\n// auto-paging form, so the path, query and body are decided in one place.\n",
		builder, canonical))
	builderRet := "managementCall"
	if fallible {
		builderRet = "(managementCall, error)"
	}
	b.WriteString(fmt.Sprintf("func (a *%s) %s(%s) %s {\n", handle, builder, strings.Join(bsig, ", "), builderRet))
	if check, ok := prechecks[canonical]; ok {
		if !fallible {
			panic("a precheck needs a fallible builder: " + canonical)
		}
		fmt.Fprintf(b, "\tif err := %s(body); err != nil {\n\t\treturn managementCall{}, err\n\t}\n", check)
	}
	b.WriteString(pre.String())
	b.WriteString(q.String())
	pathExpr := fmt.Sprintf("%q", route)
	if len(fmtArgs) > 0 {
		pathExpr = fmt.Sprintf("fmt.Sprintf(%q, %s)", route, strings.Join(fmtArgs, ", "))
	}
	b.WriteString("\treturn managementCall{\n")
	b.WriteString(fmt.Sprintf("\t\toperation:    %q,\n", canonical))
	b.WriteString(fmt.Sprintf("\t\tmethod:       %s,\n", httpMethodConst(op.Method)))
	b.WriteString(fmt.Sprintf("\t\tpathTemplate: %q,\n", op.Path))
	if op.Authenticated != nil && !*op.Authenticated {
		b.WriteString("\t\tpublic:       true,\n")
	}
	b.WriteString(fmt.Sprintf("\t\tpath:         %s,\n", pathExpr))
	if len(implicit) > 0 {
		b.WriteString("\t\tsession:      session,\n")
	}
	if q.Len() > 0 {
		b.WriteString("\t\tquery:        query,\n")
	}
	if bodyExpr != "nil" {
		b.WriteString(fmt.Sprintf("\t\tbody:         %s,\n", bodyExpr))
	}
	if fallible {
		b.WriteString("\t}, nil\n}\n\n")
	} else {
		b.WriteString("\t}\n}\n\n")
	}

	// The operation itself.
	b.WriteString(goDoc("", method, operationDoc(method, canonical, op)))
	b.WriteString(fmt.Sprintf("func (a *%s) %s(%s) %s {\n", handle, method, strings.Join(sig, ", "), retSig))
	var fwd []string
	for _, a := range args {
		if strings.HasPrefix(a.typ, "...") {
			fwd = append(fwd, a.name+"...")
		} else {
			fwd = append(fwd, a.name)
		}
	}
	if fallible {
		failure := "return err"
		if ret != "" {
			failure = fmt.Sprintf("var zero %s\n\t\treturn zero, err", ret)
		}
		b.WriteString(fmt.Sprintf("\tcall, err := a.%s(%s)\n\tif err != nil {\n\t\t%s\n\t}\n",
			builder, strings.Join(fwd, ", "), failure))
	} else {
		b.WriteString(fmt.Sprintf("\tcall := a.%s(%s)\n", builder, strings.Join(fwd, ", ")))
	}
	if ret == "" {
		b.WriteString("\treturn sendManagementNoContent(ctx, a.c, call)\n}\n\n")
	} else if op.Response.Kind == "bytes" {
		b.WriteString("\treturn sendManagementRaw(ctx, a.c, call)\n}\n\n")
	} else {
		b.WriteString(fmt.Sprintf("\treturn sendManagement[%s](ctx, a.c, call)\n}\n\n", ret))
	}

	if op.Paginated {
		inner := strings.TrimSuffix(strings.TrimPrefix(ret, "Page["), "]")
		var lead []arg
		for _, a := range args {
			if a.name != "page" {
				lead = append(lead, a)
			}
		}
		var leadSig []string
		var leadFwd []string
		leadSig = append(leadSig, "ctx context.Context")
		for _, a := range lead {
			leadSig = append(leadSig, a.name+" "+a.typ)
			leadFwd = append(leadFwd, a.name)
		}
		leadSig = append(leadSig, "start PageRequest")
		b.WriteString(goDoc("", method+"All", fmt.Sprintf(
			"walks %s to exhaustion, concatenating every page.\n\nThe auto-paging form §27.4 "+
				"rule 4 requires. It stops on an empty page even if Total disagrees, so a "+
				"misreporting server costs one wasted request rather than an unbounded loop.",
			canonical)))
		b.WriteString(fmt.Sprintf("func (a *%s) %sAll(%s) ([]%s, error) {\n", handle, method, strings.Join(leadSig, ", "), inner))
		callFwd := append(append([]string{"ctx"}, leadFwd...), "p")
		b.WriteString(fmt.Sprintf(
			"\treturn collectPages(ctx, start, func(ctx context.Context, p PageRequest) (Page[%s], error) {\n\t\treturn a.%s(%s)\n\t})\n}\n\n",
			inner, method, strings.Join(callFwd, ", ")))
	}
}

func httpMethodConst(m string) string {
	switch m {
	case "GET":
		return "http.MethodGet"
	case "POST":
		return "http.MethodPost"
	case "PUT":
		return "http.MethodPut"
	case "PATCH":
		return "http.MethodPatch"
	case "DELETE":
		return "http.MethodDelete"
	}
	return fmt.Sprintf("%q", m)
}

func hasSecretRequest(schema string) bool {
	if schema == "" {
		return false
	}
	return len(sensitiveFields()[strings.TrimPrefix(schema, "[]")]) > 0
}

// ---------------------------------------------------------------------------
// The accessors on *Client
// ---------------------------------------------------------------------------

func emitAPI() string {
	var b strings.Builder
	b.WriteString(banner)
	b.WriteString(goDoc("", "", "One accessor per §27 namespace.\n\n"+
		"§27.2 makes this namespacing normative rather than stylistic: twenty namespaces "+
		"have a List and fourteen a Get, so flattening 190 operations onto the Client "+
		"would need a disambiguating prefix invented once per operation — and would bury "+
		"the eight §1 methods most callers actually want under five times as many they "+
		"do not.\n\nEach accessor builds its handle on access and performs no I/O "+
		"(§27.2 rule 1), so holding one costs nothing and none of them runs at "+
		"construction."))
	b.WriteString("\npackage axiam\n\n")
	for _, ns := range reg.order {
		def := reg.Namespaces[ns]
		handle := pascal(ns) + "API"
		b.WriteString(goDoc("", pascal(ns), fmt.Sprintf(
			"returns the %s management namespace handle.\n\n%s", ns, def.Doc)))
		b.WriteString(fmt.Sprintf("func (c *Client) %s() *%s {\n\treturn &%s{c: c}\n}\n\n",
			pascal(ns), handle, handle))
	}
	return b.String()
}

// ---------------------------------------------------------------------------
// The generated conformance test
// ---------------------------------------------------------------------------

func exampleJSON(n *schemaNode, depth int) any {
	if depth > 6 || n == nil {
		return nil
	}
	if n.Ref != "" {
		return exampleJSON(schemaByName(refName(n.Ref)), depth+1)
	}
	if inner := n.nullableRef(); inner != "" {
		return exampleJSON(schemaByName(inner), depth+1)
	}
	if len(n.Enum) > 0 {
		return n.Enum[0]
	}
	variants := n.OneOf
	if len(variants) == 0 {
		variants = n.AnyOf
	}
	if len(variants) > 0 {
		for _, v := range variants {
			if v.typeName() != "null" {
				return exampleJSON(v, depth+1)
			}
		}
		return nil
	}
	if len(n.AllOf) > 0 {
		merged := map[string]any{}
		for _, part := range n.AllOf {
			if got, ok := exampleJSON(part, depth+1).(map[string]any); ok {
				for k, v := range got {
					merged[k] = v
				}
			}
		}
		for _, p := range propNames(n) {
			for _, r := range n.Required {
				if r == p {
					merged[p] = exampleJSON(n.Properties[p], depth+1)
				}
			}
		}
		return merged
	}
	switch n.typeName() {
	case "object":
		out := map[string]any{}
		for _, p := range propNames(n) {
			for _, r := range n.Required {
				if r == p {
					out[p] = exampleJSON(n.Properties[p], depth+1)
				}
			}
		}
		return out
	case "array":
		return []any{}
	case "integer", "number":
		return 1
	case "boolean":
		return true
	case "string":
		switch n.Format {
		case "uuid":
			return exampleUUID
		case "date-time":
			return exampleTime
		}
		return "example"
	}
	if len(n.Properties) > 0 {
		out := map[string]any{}
		for _, p := range propNames(n) {
			for _, r := range n.Required {
				if r == p {
					out[p] = exampleJSON(n.Properties[p], depth+1)
				}
			}
		}
		return out
	}
	return map[string]any{}
}

func exampleResponse(op operation) string {
	if op.Response.Kind == "none" {
		return `""`
	}
	if op.Response.Kind == "bytes" {
		return "`{}\n`"
	}
	one := exampleJSON(schemaByName(op.Response.Schema), 0)
	var payload any = one
	switch op.Response.Kind {
	case "array":
		payload = []any{one}
	case "page":
		payload = map[string]any{"items": []any{one}, "total": 1, "offset": 0, "limit": 50}
	}
	encoded, err := json.Marshal(payload)
	if err != nil {
		return `""`
	}
	return "`" + string(encoded) + "`"
}

// goLiteral builds a Go expression for a minimal valid value of a schema.
func goLiteral(n *schemaNode, secrets map[string]bool, field string, depth int) string {
	if depth > 6 || n == nil {
		return "nil"
	}
	if secrets[field] {
		return `Sensitive("example")`
	}
	if n.Ref != "" {
		return literalFor(refName(n.Ref), nil, depth+1)
	}
	if n.nullableRef() != "" || len(n.OneOf) > 0 || len(n.AnyOf) > 0 {
		return "nil"
	}
	if len(n.Enum) > 0 {
		if s, ok := n.Enum[0].(string); ok {
			return fmt.Sprintf("%q", s)
		}
	}
	switch n.typeName() {
	case "array":
		return goType(n) + "{}"
	case "integer":
		return "1"
	case "number":
		return "1"
	case "boolean":
		return "true"
	case "string":
		switch n.Format {
		case "uuid":
			return "exampleID"
		case "date-time":
			return fmt.Sprintf("%q", exampleTime)
		}
		return `"example"`
	case "object":
		return "map[string]any{}"
	}
	return "nil"
}

func literalFor(name string, secrets map[string]bool, depth int) string {
	node := schemaByName(name)
	if node == nil {
		return "nil"
	}
	if len(node.Enum) > 0 && node.typeName() == "string" {
		if s, ok := node.Enum[0].(string); ok {
			return fmt.Sprintf("%s%s", pascal(name), pascal(enumConstName(s)))
		}
	}
	if tag, arms, ok := discriminated(node); ok && len(arms) > 0 {
		arm := arms[0]
		parts := []string{fmt.Sprintf("%s: %q", pascal(tag), arm.Value)}
		for _, f := range arm.Order {
			if arm.Req[f] {
				parts = append(parts, fmt.Sprintf("%s: ptr(%s)", pascal(f), goLiteral(arm.Props[f], nil, f, depth+1)))
			}
		}
		return fmt.Sprintf("%s{%s}", pascal(name), strings.Join(parts, ", "))
	}
	if variants, ok := externallyTaggedUnion(node); ok && len(variants) > 0 {
		v := variants[0]
		return fmt.Sprintf("%s{%s: ptr(%s)}", pascal(name), pascal(v.Tag), goLiteral(v.Node, nil, v.Tag, depth+1))
	}
	props, order, required, _ := flatten(name)
	var parts []string
	for _, f := range order {
		if !required[f] {
			continue
		}
		parts = append(parts, fmt.Sprintf("%s: %s", pascal(f), goLiteral(props[f], secrets, f, depth+1)))
	}
	return fmt.Sprintf("%s{%s}", pascal(name), strings.Join(parts, ", "))
}

func callArguments(ns, opName string, op operation, secrets map[string]map[string]bool) ([]string, string) {
	implicit := implicitParams(ns, op)
	var args []string
	route := op.Path
	for _, p := range op.PathParams {
		if implicit[p.Name] {
			placeholder := "\" + orgID.String() + \""
			if p.Name == "tenant_id" {
				placeholder = "\" + tenantID.String() + \""
			}
			route = strings.ReplaceAll(route, "{"+p.Name+"}", placeholder)
			continue
		}
		if p.Format == "uuid" {
			args = append(args, "exampleID")
			route = strings.ReplaceAll(route, "{"+p.Name+"}", "\" + exampleID.String() + \"")
		} else {
			args = append(args, `"example"`)
			route = strings.ReplaceAll(route, "{"+p.Name+"}", "example")
		}
	}
	reqQ, optQ := splitQuery(op)
	for _, q := range reqQ {
		if isRequiredInteger(q) {
			args = append(args, "7")
			continue
		}
		args = append(args, `"example"`)
	}
	if op.RequestBody == "schema" {
		if body, ok := precheckTestBodies[ns+"."+opName]; ok {
			args = append(args, body)
		} else {
			args = append(args, literalFor(op.RequestSchema, secrets[op.RequestSchema], 0))
		}
	} else if stepUpOps[ns+"."+opName] {
		args = append(args, "nil")
	} else if op.RequestBody == "untyped" {
		args = append(args, "map[string]any{}")
	}
	if f := filterTypeName(ns, opName, optQ); f != "" {
		args = append(args, f+"{}")
	} else {
		for range optQ {
			args = append(args, `""`)
		}
	}
	if op.Paginated {
		args = append(args, "Limited(50)")
	}
	return args, route
}

func emitTest() string {
	secrets := sensitiveFields()
	var b strings.Builder
	var all []string
	b.WriteString(banner)
	b.WriteString(goDoc("", "", "Generated §27 surface conformance: every operation is reached once.\n\n"+
		"Per operation: the SDK issues the registry's method against the registry's path, "+
		"and decodes the response shape openapi.json declares. Semantics that are not "+
		"per-operation — sparse-update key sets, secret redaction, error mapping, "+
		"pagination walks, the manifest — are tested by hand in management_semantics_test.go "+
		"and its neighbours."))
	b.WriteString("\npackage axiam\n\n@@IMPORTS@@")

	for _, ns := range reg.order {
		def := reg.Namespaces[ns]
		for _, opName := range def.order {
			op := def.Operations[opName]
			canonical := ns + "." + opName
			all = append(all, canonical)
			args, route := callArguments(ns, opName, op, secrets)
			testName := "TestManagementSurface_" + pascal(ns) + pascal(opName)

			b.WriteString(fmt.Sprintf("// %s exercises %s.\nfunc %s(t *testing.T) {\n",
				testName, canonical, testName))
			b.WriteString("\tsrv, c := managementServer(t)\n")
			b.WriteString(fmt.Sprintf("\tsrv.mount(%s, \"%s\", %d, %s)\n",
				httpMethodConst(op.Method), route, op.Response.Status, exampleResponse(op)))
			call := fmt.Sprintf("c.%s().%s(context.Background()", pascal(ns), pascal(opName))
			for _, a := range args {
				call += ", " + a
			}
			call += ")"
			if op.Response.Kind == "none" {
				b.WriteString(fmt.Sprintf("\tif err := %s; err != nil {\n\t\tt.Fatalf(\"%s: %%v\", err)\n\t}\n", call, canonical))
			} else {
				b.WriteString(fmt.Sprintf("\tif _, err := %s; err != nil {\n\t\tt.Fatalf(\"%s: %%v\", err)\n\t}\n", call, canonical))
			}
			if op.Paginated {
				var lead []string
				for _, a := range args {
					if a != "Limited(50)" {
						lead = append(lead, a)
					}
				}
				allCall := fmt.Sprintf("c.%s().%sAll(context.Background()", pascal(ns), pascal(opName))
				for _, a := range lead {
					allCall += ", " + a
				}
				allCall += ", Limited(50))"
				b.WriteString(fmt.Sprintf("\tif _, err := %s; err != nil {\n\t\tt.Fatalf(\"%s (all): %%v\", err)\n\t}\n", allCall, canonical))
			}
			b.WriteString("}\n\n")
		}
	}

	// §27.9: "a slug-only client calling a {tenant_id} route fails client-side
	// with zero wire calls". Asserted for EVERY route that resolves an implicit
	// {org_id} or {tenant_id} rather than for one example, because the refusal
	// is generated per operation and one hand-written case would leave the other
	// twenty-nine unproven.
	b.WriteString(goDoc("", "TestGeneratedImplicitContextRefusalsMakeNoWireCall",
		"is §27.9: every route with an implicit {org_id} or {tenant_id} refuses "+
			"client-side when the client has resolved neither, without reaching the network."))
	b.WriteString("func TestGeneratedImplicitContextRefusalsMakeNoWireCall(t *testing.T) {\n")
	b.WriteString("\tsrv, anonymous := anonymousManagementServer(t)\n")
	b.WriteString("\tbefore := srv.totalCalls()\n")
	b.WriteString("\tctx := context.Background()\n")
	for _, ns := range reg.order {
		def := reg.Namespaces[ns]
		for _, opName := range def.order {
			op := def.Operations[opName]
			if len(implicitParams(ns, op)) == 0 {
				continue
			}
			canonical := ns + "." + opName
			args, _ := callArguments(ns, opName, op, secrets)
			call := fmt.Sprintf("anonymous.%s().%s(ctx", pascal(ns), pascal(opName))
			for _, a := range args {
				call += ", " + a
			}
			call += ")"
			assign := "_, err :="
			if op.Response.Kind == "none" {
				assign = "err :="
			}
			b.WriteString(fmt.Sprintf("\tif %s %s; err == nil {\n\t\tt.Errorf(%q)\n\t}\n",
				assign, call, canonical+": expected a client-side refusal with no resolved context"))
		}
	}
	b.WriteString("\tif got := srv.totalCalls(); got != before {\n")
	b.WriteString("\t\tt.Fatalf(\"expected zero wire calls, %d were made\", got-before)\n\t}\n")
	b.WriteString("}\n\n")

	sort.Strings(all)
	b.WriteString(goDoc("", "generatedSurface", "is every operation the cases above reach."))
	b.WriteString("var generatedSurface = []string{\n")
	for _, name := range all {
		b.WriteString(fmt.Sprintf("\t%q,\n", name))
	}
	b.WriteString("}\n\n")
	// §27.5 conformance, generated from the registry's own sensitive-field
	// lists. This exists because a generator that silently drops a field is a
	// class of bug the path-and-status conformance cases above cannot see: the
	// call still reaches the right route, and the secret simply is not there.
	type secretCase struct{ schema, field string }
	var secretCases []secretCase
	seenSecret := map[string]bool{}
	for _, ns := range reg.order {
		def := reg.Namespaces[ns]
		for _, opName := range def.order {
			op := def.Operations[opName]
			for _, pair := range []struct {
				schema string
				fields []string
			}{
				{op.Response.Schema, op.SensitiveResponseFields},
				{op.RequestSchema, op.SensitiveRequestFields},
			} {
				if pair.schema == "" {
					continue
				}
				for _, f := range pair.fields {
					key := pair.schema + "." + f
					if seenSecret[key] {
						continue
					}
					seenSecret[key] = true
					secretCases = append(secretCases, secretCase{strings.TrimPrefix(pair.schema, "[]"), f})
				}
			}
		}
	}
	sort.Slice(secretCases, func(i, j int) bool {
		if secretCases[i].schema != secretCases[j].schema {
			return secretCases[i].schema < secretCases[j].schema
		}
		return secretCases[i].field < secretCases[j].field
	})

	b.WriteString(goDoc("", "TestGeneratedSecretFieldsAreSensitive",
		"is §27.5: every field the registry marks secret exists on its model and is a "+
			"Sensitive.\n\nA generated model that silently dropped one would still pass every "+
			"path-and-status case above — the call reaches the right route and the secret is "+
			"simply absent — which is exactly how a one-time credential goes missing."))
	b.WriteString("func TestGeneratedSecretFieldsAreSensitive(t *testing.T) {\n")
	b.WriteString("\tsensitiveType := reflect.TypeOf(Sensitive(\"\"))\n")
	b.WriteString("\tfor _, tc := range []struct {\n\t\tmodel any\n\t\tschema, field string\n\t}{\n")
	for _, sc := range secretCases {
		b.WriteString(fmt.Sprintf("\t\t{%s{}, %q, %q},\n", pascal(sc.schema), sc.schema, sc.field))
	}
	b.WriteString("\t} {\n")
	b.WriteString(`		typ := reflect.TypeOf(tc.model)
		var found *reflect.StructField
		for i := 0; i < typ.NumField(); i++ {
			f := typ.Field(i)
			tag := f.Tag.Get("json")
			if name, _, _ := strings.Cut(tag, ","); name == tc.field {
				found = &f
				break
			}
		}
		if found == nil {
			t.Errorf("%s: the registry marks %q secret, but the generated model has no such field",
				tc.schema, tc.field)
			continue
		}
		got := found.Type
		if got.Kind() == reflect.Pointer {
			got = got.Elem()
		}
		if got != sensitiveType {
			t.Errorf("%s.%s is %s, not Sensitive: it would be logged in the clear",
				tc.schema, tc.field, found.Type)
		}
	}
}

`)

	b.WriteString(goDoc("", "TestGeneratedSurfaceCoversTheRegistry",
		"is §27.9: a partial regeneration must fail here, not ship 180 of 190.\n\n"+
			"Asserting the whole set rather than the count catches a regeneration that "+
			"dropped one operation and gained another."))
	b.WriteString(fmt.Sprintf(`func TestGeneratedSurfaceCoversTheRegistry(t *testing.T) {
	expected := expectedSurface(t)
	if len(generatedSurface) != %d {
		t.Fatalf("generated surface has %%d operations, registry declares %d", len(generatedSurface))
	}
	if len(generatedSurface) != len(expected) {
		t.Fatalf("generated %%d operations, registry declares %%d", len(generatedSurface), len(expected))
	}
	for i := range expected {
		if generatedSurface[i] != expected[i] {
			t.Fatalf("operation %%d: generated %%q, registry declares %%q", i, generatedSurface[i], expected[i])
		}
	}
}

`, reg.OperationCount, reg.OperationCount))

	// Imports derived from what was rendered, so a surface that happens not to
	// carry a uuid-typed body does not import uuid and fail to compile.
	rendered := b.String()
	imports := "import (\n\t\"context\"\n\t\"net/http\"\n\t\"reflect\"\n\t\"strings\"\n\t\"testing\"\n"
	if strings.Contains(rendered, "uuid.UUID") || strings.Contains(rendered, "uuid.MustParse") {
		imports += "\n\t\"github.com/google/uuid\"\n"
	}
	imports += ")\n\n"
	return strings.Replace(rendered, "@@IMPORTS@@", imports, 1)
}

// ---------------------------------------------------------------------------
// main
// ---------------------------------------------------------------------------

func build() (map[string]string, error) {
	files := map[string]string{
		"management_models.go":                 emitModels(),
		"management_api.go":                    emitAPI(),
		"management_surface_generated_test.go": emitTest(),
	}
	for _, ns := range reg.order {
		files["management_"+ns+".go"] = emitNamespace(ns, reg.Namespaces[ns])
	}

	formatted := make(map[string]string, len(files))
	for name, src := range files {
		out, err := format.Source([]byte(src))
		if err != nil {
			return nil, fmt.Errorf("gofmt rejected generated %s: %w", name, err)
		}
		formatted[name] = string(out)
	}
	return formatted, nil
}

func main() {
	check := flag.Bool("check", false, "verify the committed output is current instead of writing it")
	flag.Parse()

	wd, err := os.Getwd()
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	root = wd

	if err := load(); err != nil {
		fmt.Fprintf(os.Stderr, "could not read the registry or spec: %v\n", err)
		os.Exit(1)
	}

	files, err := build()
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}

	if *check {
		var stale []string
		for _, name := range sortedNames(files) {
			existing, err := os.ReadFile(filepath.Join(root, name))
			if err != nil || string(existing) != files[name] {
				stale = append(stale, name)
			}
		}
		if len(stale) > 0 {
			for _, name := range stale {
				fmt.Fprintf(os.Stderr, "FAIL: %s is stale\n", name)
			}
			fmt.Fprintln(os.Stderr, "run `go run ./internal/cmd/genmanagement`")
			os.Exit(1)
		}
		fmt.Printf("OK: %d generated files are current (%d operations)\n", len(files), reg.OperationCount)
		return
	}

	for _, name := range sortedNames(files) {
		if err := os.WriteFile(filepath.Join(root, name), []byte(files[name]), 0o644); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
	}
	fmt.Printf("wrote %d files: %d operations across %d namespaces\n",
		len(files), reg.OperationCount, reg.NamespaceCount)
}
