package main

import (
	"bytes"
	"context"
	"encoding/json"
	"net"
	"strconv"
	"strings"
	"testing"
)

// startServer démarre un faux service SSH local et renvoie son port.
func startServer(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			c.Write([]byte("SSH-2.0-Test\r\n"))
			c.Close()
		}
	}()
	return ln.Addr().(*net.TCPAddr).Port
}

func runCLI(args ...string) (code int, stdout, stderr string) {
	var out, errOut bytes.Buffer
	code = run(context.Background(), args, &out, &errOut)
	return code, out.String(), errOut.String()
}

func TestRunTextOutput(t *testing.T) {
	port := strconv.Itoa(startServer(t))
	code, out, errOut := runCLI("-p", port, "-banner", "127.0.0.1")
	if code != exitOK {
		t.Fatalf("code de sortie %d, stderr : %s", code, errOut)
	}
	for _, want := range []string{port + "/tcp", "ouvert", "SSH-2.0-Test", "1 ouvert(s)"} {
		if !strings.Contains(out, want) {
			t.Errorf("la sortie ne contient pas %q :\n%s", want, out)
		}
	}
}

func TestRunJSONOutput(t *testing.T) {
	port := startServer(t)
	code, out, errOut := runCLI("127.0.0.1", "-json", "-p", strconv.Itoa(port))
	if code != exitOK {
		t.Fatalf("code de sortie %d, stderr : %s", code, errOut)
	}
	var rep jsonReport
	if err := json.Unmarshal([]byte(out), &rep); err != nil {
		t.Fatalf("JSON invalide : %v\n%s", err, out)
	}
	if rep.IP != "127.0.0.1" || rep.PortsScanned != 1 || len(rep.Results) != 1 {
		t.Fatalf("rapport inattendu : %+v", rep)
	}
	if r := rep.Results[0]; r.Port != port || r.State != "open" {
		t.Errorf("résultat inattendu : %+v", r)
	}
}

func TestRunUsageErrors(t *testing.T) {
	tests := [][]string{
		{},                                // pas d'hôte
		{"-p", "0", "localhost"},          // port invalide
		{"-p", "10-5", "localhost"},       // plage à l'envers
		{"-timeout", "0s", "localhost"},   // délai nul
		{"-workers", "0", "localhost"},    // aucun worker
		{"-option-inconnue", "localhost"}, // option inconnue
		{"localhost", "autre-hote"},       // deux hôtes
	}
	for _, args := range tests {
		if code, _, _ := runCLI(args...); code != exitUsage {
			t.Errorf("run(%q) = %d, attendu %d", args, code, exitUsage)
		}
	}
}

func TestRunHelp(t *testing.T) {
	code, _, errOut := runCLI("-h")
	if code != exitOK || !strings.Contains(errOut, "Utilisation") {
		t.Errorf("code %d, aide :\n%s", code, errOut)
	}
}

func TestParseArgsFlagsAfterHost(t *testing.T) {
	var stderr bytes.Buffer
	cfg, err := parseArgs([]string{"localhost", "-p", "80", "-json", "-v"}, &stderr)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.host != "localhost" || cfg.ports != "80" || !cfg.json || !cfg.verbose {
		t.Errorf("configuration inattendue : %+v", cfg)
	}
}
