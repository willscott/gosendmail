package lib

import (
	"regexp"
	"strings"
)

// logPrefix matches the date / time prefix the standard `log` package adds to
// each line by default, e.g. "2006/01/02 15:04:05 " or "15:04:05.000000 ".
var logPrefix = regexp.MustCompile(`^(?:\d{4}/\d{2}/\d{2} )?(?:\d{2}:\d{2}:\d{2}(?:\.\d+)? )?`)

// InterpretLog matches the output of a `sendmail` command
// for a given ParsedMessage. Output lines indicating the
// message was delivered are used to remove remaining recipients
// where redelivery is needed.
func InterpretLog(l string, parsed *ParsedMessage) {
	for _, line := range strings.Split(l, "\n") {
		line = logPrefix.ReplaceAllString(strings.TrimRight(line, "\r"), "")
		if strings.HasPrefix(line, "Fatal") {
			return
		}
		if rcpts, ok := strings.CutPrefix(line, "Delivered:"); ok {
			parsed.RemoveRecipients(strings.TrimSpace(rcpts))
		}
	}
}
