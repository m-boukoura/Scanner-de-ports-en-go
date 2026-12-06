// Package scanner implémente un scan de ports TCP par connexion complète
// (« TCP connect scan ») : pour chaque port, on tente d'ouvrir une connexion
// et on observe ce que répond la machine.
package scanner

import (
	"context"
	"errors"
	"fmt"
	"net"
	"slices"
	"strconv"
	"sync"
	"time"
)

// Valeurs par défaut des options.
const (
	DefaultTimeout = 500 * time.Millisecond
	DefaultWorkers = 200
)

// State décrit l'état d'un port après le scan.
type State string

const (
	// Open : la connexion TCP a abouti, un service écoute sur ce port.
	Open State = "open"
	// Closed : la machine a refusé la connexion, rien n'écoute sur ce port.
	Closed State = "closed"
	// Filtered : aucune réponse avant le délai, un pare-feu bloque sans doute le port.
	Filtered State = "filtered"
)

// Label renvoie le libellé français de l'état, pour l'affichage.
func (s State) Label() string {
	switch s {
	case Open:
		return "ouvert"
	case Closed:
		return "fermé"
	case Filtered:
		return "filtré"
	}
	return string(s)
}

// Result est le résultat du scan d'un port.
type Result struct {
	Port    int
	State   State
	Service string        // service habituel du port, s'il est connu
	Banner  string        // première réponse du service (option Banner)
	Latency time.Duration // temps mis pour obtenir la réponse
}

// Options règle le comportement du scanner.
type Options struct {
	// Timeout est le délai maximum pour établir une connexion,
	// et aussi pour lire une bannière. Par défaut : DefaultTimeout.
	Timeout time.Duration
	// Workers est le nombre de ports testés en même temps. Par défaut : DefaultWorkers.
	Workers int
	// Banner active la lecture de la bannière des ports ouverts.
	Banner bool
	// OnResult, s'il est défini, est appelé pour chaque port dès qu'il est scanné
	// (pratique pour afficher une progression). Les appels ne sont jamais simultanés.
	OnResult func(Result)
}

func (o Options) withDefaults(nPorts int) Options {
	if o.Timeout <= 0 {
		o.Timeout = DefaultTimeout
	}
	if o.Workers <= 0 {
		o.Workers = DefaultWorkers
	}
	o.Workers = max(1, min(o.Workers, nPorts))
	return o
}

// Resolve renvoie l'adresse IP de host, qui peut être un nom de machine ou une IP.
// Si le nom a plusieurs adresses, l'IPv4 est préférée.
func Resolve(ctx context.Context, host string) (net.IP, error) {
	if ip := net.ParseIP(host); ip != nil {
		return ip, nil
	}
	addrs, err := net.DefaultResolver.LookupIPAddr(ctx, host)
	if err != nil {
		return nil, fmt.Errorf("impossible de résoudre %q : %w", host, err)
	}
	if len(addrs) == 0 {
		return nil, fmt.Errorf("aucune adresse IP trouvée pour %q", host)
	}
	for _, a := range addrs {
		if a.IP.To4() != nil {
			return a.IP, nil
		}
	}
	return addrs[0].IP, nil
}

// Scan teste chaque port de la liste sur l'adresse ip et renvoie les résultats triés par port.
//
// Les ports sont répartis entre opts.Workers goroutines qui travaillent en parallèle.
// Si ctx est annulé (par exemple avec Ctrl+C), Scan s'arrête au plus vite et renvoie
// les résultats déjà obtenus, accompagnés de l'erreur ctx.Err().
func Scan(ctx context.Context, ip net.IP, ports []int, opts Options) ([]Result, error) {
	opts = opts.withDefaults(len(ports))

	jobs := make(chan int)
	results := make(chan Result)

	// Les workers prennent les ports un par un dans jobs et envoient leur résultat.
	var wg sync.WaitGroup
	for range opts.Workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for port := range jobs {
				if r, ok := scanPort(ctx, ip, port, opts); ok {
					results <- r
				}
			}
		}()
	}

	// Distribution des ports, interrompue si le scan est annulé.
	go func() {
		defer close(jobs)
		for _, p := range ports {
			select {
			case jobs <- p:
			case <-ctx.Done():
				return
			}
		}
	}()

	// Quand tous les workers ont fini, on ferme results pour terminer la collecte.
	go func() {
		wg.Wait()
		close(results)
	}()

	// Collecte : une seule goroutine, donc OnResult n'est jamais appelé en parallèle.
	all := make([]Result, 0, len(ports))
	for r := range results {
		all = append(all, r)
		if opts.OnResult != nil {
			opts.OnResult(r)
		}
	}

	slices.SortFunc(all, func(a, b Result) int { return a.Port - b.Port })
	return all, ctx.Err()
}

// scanPort teste un port. Le booléen vaut false si le scan a été annulé entre-temps.
func scanPort(ctx context.Context, ip net.IP, port int, opts Options) (Result, bool) {
	r := Result{Port: port, Service: ServiceName(port)}
	addr := net.JoinHostPort(ip.String(), strconv.Itoa(port))

	dialer := net.Dialer{Timeout: opts.Timeout}
	start := time.Now()
	conn, err := dialer.DialContext(ctx, "tcp", addr)
	r.Latency = time.Since(start)

	if err != nil {
		if ctx.Err() != nil {
			return r, false
		}
		r.State = classify(err)
		return r, true
	}
	defer conn.Close()

	r.State = Open
	if opts.Banner {
		r.Banner = grabBanner(conn, ip.String(), opts.Timeout)
	}
	return r, true
}

// classify déduit l'état d'un port de l'erreur de connexion :
// pas de réponse dans les temps → filtré ; refus explicite (ou autre erreur) → fermé.
func classify(err error) State {
	var netErr net.Error
	if errors.As(err, &netErr) && netErr.Timeout() {
		return Filtered
	}
	return Closed
}
