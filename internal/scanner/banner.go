package scanner

import (
	"bytes"
	"errors"
	"net"
	"strings"
	"time"
)

// maxBannerLen est la longueur maximale d'une bannière affichée.
const maxBannerLen = 80

// grabBanner essaie d'identifier le service qui écoute derrière conn.
//
// Beaucoup de services se présentent dès la connexion (SSH, FTP, SMTP…) :
// on commence donc par écouter. Si le service reste muet, c'est souvent
// qu'il attend que le client parle en premier, comme un serveur web :
// on lui envoie alors une requête HTTP minimale.
func grabBanner(conn net.Conn, host string, timeout time.Duration) string {
	buf := make([]byte, 1024)

	_ = conn.SetReadDeadline(time.Now().Add(timeout))
	n, err := conn.Read(buf)
	if n > 0 {
		return cleanBanner(buf[:n])
	}
	var netErr net.Error
	if !errors.As(err, &netErr) || !netErr.Timeout() {
		return "" // connexion fermée par le service : rien à lire
	}

	_ = conn.SetDeadline(time.Now().Add(timeout))
	req := "HEAD / HTTP/1.0\r\nHost: " + host + "\r\nUser-Agent: portscan\r\n\r\n"
	if _, err := conn.Write([]byte(req)); err != nil {
		return ""
	}
	n = readUntilFullOrTimeout(conn, buf)
	if n == 0 {
		return ""
	}
	if bytes.HasPrefix(buf[:n], []byte("HTTP/")) {
		return httpBanner(buf[:n])
	}
	return cleanBanner(buf[:n])
}

// readUntilFullOrTimeout lit jusqu'à remplir buf, ou jusqu'à la fin ou l'échéance de la connexion.
func readUntilFullOrTimeout(conn net.Conn, buf []byte) int {
	total := 0
	for total < len(buf) {
		n, err := conn.Read(buf[total:])
		total += n
		if err != nil {
			break
		}
		if bytes.Contains(buf[:total], []byte("\r\n\r\n")) {
			break // fin des en-têtes HTTP : inutile d'attendre la suite
		}
	}
	return total
}

// httpBanner résume une réponse HTTP : ligne de statut et en-tête Server s'il existe,
// par exemple « HTTP/1.1 200 OK (nginx/1.24.0) ».
func httpBanner(resp []byte) string {
	lines := strings.Split(string(resp), "\n")
	status := strings.TrimSpace(lines[0])
	for _, line := range lines[1:] {
		name, value, ok := strings.Cut(line, ":")
		if ok && strings.EqualFold(strings.TrimSpace(name), "Server") {
			if server := strings.TrimSpace(value); server != "" {
				return cleanBanner([]byte(status + " (" + server + ")"))
			}
		}
	}
	return cleanBanner([]byte(status))
}

// cleanBanner rend une réponse brute affichable sur une ligne : les caractères
// non imprimables deviennent des espaces, les espaces multiples sont fusionnés
// et le texte est tronqué à maxBannerLen caractères.
func cleanBanner(raw []byte) string {
	var b strings.Builder
	space := false
	for _, c := range raw {
		if c >= 0x21 && c <= 0x7e {
			b.WriteByte(c)
			space = false
			continue
		}
		if !space && b.Len() > 0 {
			b.WriteByte(' ')
			space = true
		}
	}
	s := strings.TrimSpace(b.String()) // uniquement de l'ASCII : 1 octet = 1 caractère
	if len(s) > maxBannerLen {
		s = s[:maxBannerLen-1] + "…"
	}
	return s
}
