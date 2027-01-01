package starttls

import (
	"bufio"
	"fmt"
	"strings"
	"testing"
)

func TestPraxisReplyGrammar(t *testing.T) {
	// Reply code must be exactly three ASCII digits and its separator space/hyphen if present.
	for _, input := range []string{"250Xgarbage\r\n250 STARTTLS\r\n", "25 \r\n", "+25 \r\n", "250\tbad\r\n250 STARTTLS\r\n", "250 STARTTLS\n"} {
		_, err := reply(bufio.NewReader(strings.NewReader(input)), 250)
		if err == nil {
			t.Errorf("accepted malformed reply %q", input)
		}
	}
}
func TestPraxisReplyValidModes(t *testing.T) {
	for _, input := range []string{"250\r\n", "250 STARTTLS\r\n", "250-first line\r\n250 STARTTLS\r\n"} {
		if _, err := reply(bufio.NewReader(strings.NewReader(input)), 250); err != nil {
			t.Errorf("valid reply %q: %v", input, err)
		}
	}
}
func TestPraxisRejectWrongCodes(t *testing.T) {
	for code := 200; code < 300; code++ {
		input := fmt.Sprintf("%03d result\r\n", code)
		_, err := reply(bufio.NewReader(strings.NewReader(input)), 250)
		if (err == nil) != (code == 250) {
			t.Fatalf("want 250, got %d error=%v", code, err)
		}
	}
}
