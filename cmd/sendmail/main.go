package main

import (
	"bytes"
	"errors"
	"io"
	"log"
	"net/textproto"
	"os"

	"github.com/spf13/viper"
	"github.com/willscott/gosendmail/lib"
)

// Sendmail negotiates a series of SMTP connections with remote servers
// to deliver a message sent on stdin. It is stateless.
//
// The output (log.Fatalf / log.Printf) from this process are parsed
// by lib/log.go in the signmail commanding process.
// The expected convention is that lines follow one of these formats:
//   - "Info: " - ignored
//   - "Delivered: <recipients>" - indication of successful delivery
//   - "Fatal: " - indication that an error occurred
//   - "Permanent: <code> <msg>" - precedes a "Fatal: " line when the remote
//     mail server rejected the message with a 5xx reply. Without it, a failure
//     should be treated as temporary.
func main() {
	// get config
	viper.AddConfigPath("$HOME/.gosendmail")
	viper.AddConfigPath(".")
	viper.SetDefault("tls", true)
	viper.SetDefault("selfsigned", false)
	viper.SetDefault("recipients", "")
	viper.SetDefault("sender", "")
	viper.SetEnvPrefix("gosendmail")
	viper.AutomaticEnv()
	err := viper.ReadInConfig()
	if err != nil {
		log.Fatal(err)
	}

	// get mail as input
	msg := lib.ReadMessage(os.Stdin)

	// Parse msg
	parsed := lib.ParseMessage(&msg)

	// Set explicit sender if specified
	if explicitFrom := viper.GetString("sender"); explicitFrom != "" {
		if err := parsed.SetSender(explicitFrom); err != nil {
			log.Fatalf("Fatal: %v\n", err)
		}
	}
	cfg := lib.GetConfig(parsed.SourceDomain)
	if cfg == nil {
		log.Fatalf("Fatal: No configuration for sender %s\n", parsed.SourceDomain)
	}

	rcptOverride := viper.GetString("recipients")
	if rcptOverride != "" {
		parsed.SetRecipients(rcptOverride)
	}

	for _, dest := range parsed.DestDomain {
		log.Printf("Info: connecting to %s\n", dest)
		SendTo(dest, &parsed, cfg, msg, viper.GetBool("tls"), viper.GetBool("selfsigned"))
	}
	log.Printf("Info: finished\n")
}

func SendTo(dest string, parsed *lib.ParsedMessage, cfg *lib.Config, msg []byte, tls bool, selfSigned bool) {
	// enumerate possible mx IPs
	hosts := lib.FindServers(dest)

	// open connection
	conn, hostname := lib.DialFromList(hosts, cfg)
	helloSrc := parsed.SourceDomain
	if len(cfg.SourceHost) > 0 {
		helloSrc = cfg.SourceHost
	}
	if err := conn.Hello(helloSrc); err != nil {
		fatal(err, "negotiating hello with %s", hostname)
	}

	// try ssl upgrade
	if tls {
		if err := lib.StartTLS(conn, hostname, cfg, selfSigned); err != nil {
			fatal(err, "negotiating starttls with %s", hostname)
		}
	}

	// send email
	if err := conn.Mail(parsed.Sender); err != nil {
		fatal(err, "setting mailfrom")
	}

	rcpts := ""
	for _, rcpt := range parsed.Rcpt[dest] {
		if err := conn.Rcpt(rcpt); err != nil {
			fatal(err, "setting rcpt %s", rcpt)
		}
		if rcpts != "" {
			rcpts = rcpts + ", "
		}
		rcpts = rcpts + rcpt
	}

	// Send the email body.
	wc, err := conn.Data()
	if err != nil {
		fatal(err, "sending data")
	}

	if _, err := io.Copy(wc, bytes.NewReader(msg)); err != nil {
		fatal(err, "copying bytes of body")
	}
	err = wc.Close()
	if err != nil {
		fatal(err, "concluding data")
	}

	log.Printf("Delivered: %s\n", rcpts)

	// Send the QUIT command and close the connection.
	conn.Quit()
}

// fatal exits after logging err. When err is a 5xx reply from the remote
// server, it first logs a "Permanent: " line so callers know not to retry.
func fatal(err error, format string, args ...any) {
	var reply *textproto.Error
	if errors.As(err, &reply) && reply.Code >= 500 && reply.Code < 600 {
		log.Printf("Permanent: %d %s\n", reply.Code, reply.Msg)
	}
	log.Fatalf("Fatal: "+format+": %v\n", append(args, err)...)
}
