package wireguard

// The client writes requests to the helper's stdin and the helper writes
// messages to its stdout, one JSON object per line. The client sends the next
// request only after the reply to the previous one.
//
// The first message is "ready". A helper that cannot start sends "closed" with
// the failure instead and ends.

type operation string

const (
	opActivate operation = "activate"
	opPeer     operation = "peer"
)

type request struct {
	Op        operation `json:"op"`
	Interface Interface `json:"interface,omitempty"`
}

type messageKind string

const (
	kindReady  messageKind = "ready"
	kindReply  messageKind = "reply"
	kindClosed messageKind = "closed"
)

type message struct {
	Kind messageKind `json:"kind"`

	// Managed and Unused belong to the ready message.
	Managed []Interface `json:"managed,omitempty"`
	Unused  []Interface `json:"unused,omitempty"`

	Failure  *failure `json:"failure,omitempty"`
	Warnings []string `json:"warnings,omitempty"`
	Own      *Link    `json:"own,omitempty"`

	Endpoint string `json:"endpoint,omitempty"`
	// Handshake is in Unix seconds; 0 means no handshake yet.
	Handshake int64 `json:"handshake,omitempty"`
}

type failureKind string

const (
	failConflict failureKind = "conflict"
	failDown     failureKind = "down"
	failUp       failureKind = "up"
	failRejected failureKind = "rejected"
	failOther    failureKind = "other"
)

type failure struct {
	Kind      failureKind `json:"kind"`
	Interface Interface   `json:"interface,omitempty"`
	Text      string      `json:"text,omitempty"`
}
