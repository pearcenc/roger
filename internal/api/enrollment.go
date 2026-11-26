package api

// RequesterRegistration is signed by the registering key using ordinary HTTP auth.
type RequesterRegistration struct {
	V         int    `json:"v"`
	ID        string `json:"id"`
	Label     string `json:"label"`
	PublicKey string `json:"publicKey"`
}
type Enrollment struct {
	V           int    `json:"v"`
	ID          string `json:"id"`
	Label       string `json:"label"`
	PublicKey   string `json:"publicKey"`
	Fingerprint string `json:"fingerprint"`
	State       string `json:"state"`
	ExpiresAt   uint64 `json:"expiresAt"`
}
type Enrollments struct {
	V           int          `json:"v"`
	Enrollments []Enrollment `json:"enrollments"`
}
type EnrollmentDecision struct {
	V           int    `json:"v"`
	Decision    string `json:"decision"`
	Fingerprint string `json:"fingerprint"`
	ExpiresAt   uint64 `json:"expiresAt"`
}

type RequesterRevocation struct {
	V           int    `json:"v"`
	Fingerprint string `json:"fingerprint"`
}
