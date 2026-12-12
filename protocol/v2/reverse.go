package v2

const (
	CapabilityVLESSReverse = "vless_reverse"
	ProbeVLESSReverse      = "testReverse"
)

// ReverseForward describes one side of a managed VLESS reverse tunnel.
// An inbound ID identifies the public side. The home side receives dial settings.
type ReverseForward struct {
	ID          string `json:"id"`
	InboundID   string `json:"inbound_id,omitempty"`
	Enabled     bool   `json:"enabled"`
	UUID        string `json:"uuid,omitempty"`
	Address     string `json:"address,omitempty"`
	Port        int    `json:"port,omitempty"`
	Flow        string `json:"flow,omitempty"`
	SNI         string `json:"sni,omitempty"`
	PublicKey   string `json:"public_key,omitempty"`
	ShortID     string `json:"short_id,omitempty"`
	Fingerprint string `json:"fingerprint,omitempty"`
}
