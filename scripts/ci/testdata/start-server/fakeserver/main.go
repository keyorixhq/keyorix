// Command fakeserver stands in for keyorix-server in the scripts/start-server.sh test
// (scripts/ci/start_server_test.go). It records how it was called and, in server mode,
// listens where the generated config says, so the test proves the script's config edits
// reach the process that reads the config. It exits on its own after FAKE_SERVER_TTL
// seconds (default 20) so a test that dies early cannot leave it running.
package main

import (
	"bufio"
	"fmt"
	"net"
	"net/http"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// template mirrors the two lines of the real `admin init --dev` config that
// scripts/start-server.sh rewrites (server.http host comment and port).
const template = `server:
  http:
    enabled: true
    # host: "127.0.0.1"
    port: "8080"
  grpc:
    port: "9090"
`

func record(kind string, args []string) {
	f, err := os.OpenFile(os.Getenv("FAKE_SERVER_LOG"), os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600) // #nosec G703 G304 -- test-only fake; the path is set by the test in its own temp dir
	if err != nil {
		fmt.Fprintln(os.Stderr, "fakeserver: cannot open FAKE_SERVER_LOG:", err)
		os.Exit(99)
	}
	defer func() { _ = f.Close() }()
	cwd, _ := os.Getwd()
	_, _ = fmt.Fprintf(f, "%s\tcwd=%s\targs=%s\tconfig_env=%s\tpassphrase_set=%t\n",
		kind, cwd, strings.Join(args, " "), os.Getenv("KEYORIX_CONFIG_PATH"), os.Getenv("KEYORIX_MASTER_PASSWORD") != "")
}

func configValue(path string, re *regexp.Regexp) string {
	f, err := os.Open(path) // #nosec G703 G304 -- test-only fake; the path is the config the script under test generated
	if err != nil {
		return ""
	}
	defer func() { _ = f.Close() }()
	s := bufio.NewScanner(f)
	for s.Scan() {
		if m := re.FindStringSubmatch(s.Text()); m != nil {
			return m[1]
		}
	}
	return ""
}

func main() {
	args := os.Args[1:]
	if len(args) > 0 && args[0] == "admin" {
		record("admin", args)
		step := ""
		if len(args) > 1 {
			step = args[1]
		}
		if os.Getenv("FAKE_FAIL_STEP") == step {
			fmt.Fprintln(os.Stderr, "fakeserver: forced failure of admin", step)
			os.Exit(1)
		}
		if step == "init" {
			for i, a := range args {
				if a == "--config" && i+1 < len(args) {
					if err := os.WriteFile(args[i+1], []byte(template), 0o600); err != nil { // #nosec G703 -- test-only fake; the path is the --config the script under test passes
						fmt.Fprintln(os.Stderr, err)
						os.Exit(1)
					}
				}
			}
		}
		return
	}

	record("serve", args)
	if os.Getenv("FAKE_EXIT_ON_START") != "" {
		fmt.Fprintln(os.Stderr, "fakeserver: exiting at start as asked")
		os.Exit(3)
	}
	cfg := os.Getenv("KEYORIX_CONFIG_PATH")
	host := configValue(cfg, regexp.MustCompile(`^    host: "([^"]+)"$`))
	port := configValue(cfg, regexp.MustCompile(`^    port: "(\d+)"$`))
	if host == "" {
		host = "127.0.0.1" // the real server's default when the key is omitted
	}
	ln, err := net.Listen("tcp", net.JoinHostPort(host, port))
	if err != nil {
		fmt.Fprintln(os.Stderr, "fakeserver:", err)
		os.Exit(1)
	}
	record("listen "+ln.Addr().String(), nil)

	ttl := 20
	if v, err := strconv.Atoi(os.Getenv("FAKE_SERVER_TTL")); err == nil && v > 0 {
		ttl = v
	}
	time.AfterFunc(time.Duration(ttl)*time.Second, func() { os.Exit(0) })
	mux := http.NewServeMux()
	mux.HandleFunc("/health", func(w http.ResponseWriter, _ *http.Request) { _, _ = fmt.Fprint(w, "ok") })
	_ = (&http.Server{Handler: mux, ReadHeaderTimeout: 5 * time.Second}).Serve(ln)
}
