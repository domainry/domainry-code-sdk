// Package codesdk is the service-side integration boundary for driving a
// Domainry coding Workspace from a concrete business Agent implementation,
// Automation, or Integration source. The generic domainry-agent framework
// does not depend on this package; Agent routing and delegation decisions
// belong to the concrete business service.
//
// It obtains source-bound access from Domainry Console, calls the Workspace
// Runtime through direct or Relay HTTP, and preserves the caller's
// stable message identity across guarded Prompt and Steer retries. Model text
// is untrusted output; callers use GetDeliveryEvidence for Run-bound Git and
// pull-request facts.
package codesdk
