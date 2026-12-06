package scanner

import (
	"bufio"
	"context"
	"errors"
	"net"
	"strings"
	"testing"
	"time"
)

var localhost = net.ParseIP("127.0.0.1")

// listen démarre un faux service sur un port libre de 127.0.0.1 et renvoie ce port.
// handle est appelé pour chaque connexion reçue (nil : on accepte puis on ferme).
func listen(t *testing.T, handle func(net.Conn)) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				if handle != nil {
					handle(conn)
				}
			}()
		}
	}()
	return ln.Addr().(*net.TCPAddr).Port
}

// freePort renvoie un port sur lequel rien n'écoute.
func freePort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	ln.Close()
	return port
}

func scanOne(t *testing.T, port int, opts Options) Result {
	t.Helper()
	results, err := Scan(context.Background(), localhost, []int{port}, opts)
	if err != nil {
		t.Fatal(err)
	}
	if len(results) != 1 {
		t.Fatalf("1 résultat attendu, reçu %d", len(results))
	}
	return results[0]
}

func TestScanOpenAndClosedPorts(t *testing.T) {
	open := listen(t, nil)
	closed := freePort(t)

	var calls int
	results, err := Scan(context.Background(), localhost, []int{closed, open}, Options{
		Timeout:  time.Second,
		OnResult: func(Result) { calls++ },
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(results) != 2 || calls != 2 {
		t.Fatalf("2 résultats et 2 appels à OnResult attendus, reçu %d et %d", len(results), calls)
	}
	if results[0].Port > results[1].Port {
		t.Errorf("résultats non triés : %d avant %d", results[0].Port, results[1].Port)
	}
	for _, r := range results {
		switch r.Port {
		case open:
			if r.State != Open {
				t.Errorf("port %d : état %q, attendu %q", r.Port, r.State, Open)
			}
		case closed:
			if r.State == Open {
				t.Errorf("port %d : détecté ouvert alors que rien n'y écoute", r.Port)
			}
		}
	}
}

func TestScanReadsBanner(t *testing.T) {
	port := listen(t, func(c net.Conn) {
		c.Write([]byte("SSH-2.0-OpenSSH_9.6 Test\r\n"))
		time.Sleep(200 * time.Millisecond)
	})
	r := scanOne(t, port, Options{Timeout: time.Second, Banner: true})
	if r.State != Open || r.Banner != "SSH-2.0-OpenSSH_9.6 Test" {
		t.Errorf("état %q, bannière %q", r.State, r.Banner)
	}
}

func TestScanProbesSilentHTTPServer(t *testing.T) {
	port := listen(t, func(c net.Conn) {
		// Un serveur web ne parle qu'après avoir reçu une requête.
		req, err := bufio.NewReader(c).ReadString('\n')
		if err != nil || !strings.HasPrefix(req, "HEAD / HTTP/1.0") {
			return
		}
		c.Write([]byte("HTTP/1.1 200 OK\r\nContent-Length: 0\r\nServer: test-server/1.0\r\n\r\n"))
	})
	r := scanOne(t, port, Options{Timeout: 300 * time.Millisecond, Banner: true})
	if want := "HTTP/1.1 200 OK (test-server/1.0)"; r.Banner != want {
		t.Errorf("bannière %q, attendu %q", r.Banner, want)
	}
}

func TestScanWithoutBannerOption(t *testing.T) {
	port := listen(t, func(c net.Conn) { c.Write([]byte("hello\r\n")) })
	if r := scanOne(t, port, Options{Timeout: time.Second}); r.Banner != "" {
		t.Errorf("aucune bannière attendue sans l'option Banner, reçu %q", r.Banner)
	}
}

func TestScanCancelled(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	ports := make([]int, 100)
	for i := range ports {
		ports[i] = i + 1
	}
	results, err := Scan(ctx, localhost, ports, Options{})
	if !errors.Is(err, context.Canceled) {
		t.Errorf("erreur %v, attendu context.Canceled", err)
	}
	if len(results) != 0 {
		t.Errorf("aucun résultat attendu après annulation, reçu %d", len(results))
	}
}

func TestResolve(t *testing.T) {
	ip, err := Resolve(context.Background(), "127.0.0.1")
	if err != nil || !ip.Equal(localhost) {
		t.Errorf("Resolve(127.0.0.1) = %v, %v", ip, err)
	}
	ip, err = Resolve(context.Background(), "localhost")
	if err != nil || !ip.IsLoopback() {
		t.Errorf("Resolve(localhost) = %v, %v", ip, err)
	}
	if _, err := Resolve(context.Background(), "hote-qui-nexiste-pas.invalid"); err == nil {
		t.Error("une erreur était attendue pour un nom introuvable")
	}
}

func TestCleanBanner(t *testing.T) {
	tests := []struct{ in, want string }{
		{"SSH-2.0-OpenSSH_9.6\r\n", "SSH-2.0-OpenSSH_9.6"},
		{"220  mail.example.com\r\n  ESMTP\r\n", "220 mail.example.com ESMTP"},
		{"J\x00\x00\x00\n8.0.36\x00abc", "J 8.0.36 abc"},
		{"\x00\x01\x02", ""},
		{strings.Repeat("a", 200), strings.Repeat("a", maxBannerLen-1) + "…"},
	}
	for _, tt := range tests {
		if got := cleanBanner([]byte(tt.in)); got != tt.want {
			t.Errorf("cleanBanner(%q) = %q, attendu %q", tt.in, got, tt.want)
		}
	}
}

func TestStateLabel(t *testing.T) {
	if Open.Label() != "ouvert" || Closed.Label() != "fermé" || Filtered.Label() != "filtré" {
		t.Error("libellés français inattendus")
	}
}
