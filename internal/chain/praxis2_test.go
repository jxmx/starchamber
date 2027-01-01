package chain

import (
	"bytes"
	"testing"
)

func TestPraxis2DERWithPEMSentinel(t *testing.T) {
	// An otherwise legitimate DER certificate may have text resembling a PEM marker.
	// Decode is documented to accept DER. The marker inside DER is not a header.
	c := issue(t, "CN-like -----BEGIN value", nil)
	if !bytes.Contains(c.der, []byte("-----BEGIN ")) {
		t.Fatal("fixture does not contain marker")
	}
	if _, e := Decode(issue(t, "plain", nil).der); e != nil {
		t.Fatalf("plain DER control: %v", e)
	}
	actual, e := Decode(c.der)
	if e != nil || len(actual) != 1 || !bytes.Equal(actual[0], c.der) {
		t.Errorf("valid DER rejected or changed: %v entries=%d", e, len(actual))
	}
}
