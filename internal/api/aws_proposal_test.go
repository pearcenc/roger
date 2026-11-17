package api

import "testing"

func FuzzAWSProposalDecision(f *testing.F) {
	f.Add([]byte(`{"v":1,"decision":"accepted"}`))
	f.Add([]byte(`{"v":1,"decision":"denied"}`))
	f.Add([]byte(`{"v":1,"decision":"accepted","decision":"denied"}`))
	f.Fuzz(func(t *testing.T, data []byte) { var d AWSProposalDecision; _ = DecodeV1(data, &d) })
}
