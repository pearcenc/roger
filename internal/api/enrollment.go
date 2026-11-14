package api

// RequesterRegistration is signed by the registering key using ordinary HTTP auth.
// The CA fingerprint selects an already paired phone; it is not a credential.
type RequesterRegistration struct {
	V             int    `json:"v"`
	ID            string `json:"id"`
	Label         string `json:"label"`
	PublicKey     string `json:"publicKey"`
	CAFingerprint string `json:"caFingerprint,omitempty"`
}
type Enrollment struct {
	V           int      `json:"v"`
	ID          string   `json:"id"`
	Label       string   `json:"label"`
	PublicKey   string   `json:"publicKey"`
	Fingerprint string   `json:"fingerprint"`
	State       string   `json:"state"`
	Hosts       []string `json:"hosts"`
}
type Enrollments struct {
	V           int          `json:"v"`
	Enrollments []Enrollment `json:"enrollments"`
}
type EnrollmentDecision struct {
	V        int      `json:"v"`
	Decision string   `json:"decision"`
	Hosts    []string `json:"hosts"`
}
