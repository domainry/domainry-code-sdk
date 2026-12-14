// Package praxissdk is the service-side Go SDK for driving a Praxis coding
// Workspace using an explicit Resource Delegation.
//
// Callers configure the exact Identity origin, Control origin, Delegation ID,
// Workspace ID, execution Purpose, and a service-principal token source. The
// client exchanges the explicit Resource Delegation at Praxis Identity for a
// short-lived delegated access token bound to the target Tenant, User,
// Workspace, Audience ("praxis-control"), Resource ("runtime_workspace"),
// Action ("operate"), and Purpose, and then invokes Praxis Control's delegated
// Workspace command endpoint and optional Workspace Runtime HTTP APIs.
package praxissdk
