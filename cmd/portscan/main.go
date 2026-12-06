// Commande portscan : scanner de ports TCP en ligne de commande.
//
// À n'utiliser que sur des machines qui vous appartiennent
// ou pour lesquelles vous avez une autorisation explicite.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"time"

	"github.com/m-boukoura/Scanner-de-ports-en-go/internal/scanner"
)

const usage = `portscan — scanner de ports TCP écrit en Go

Utilisation :
  portscan [options] <hôte>

Exemples :
  portscan localhost
  portscan -p 22,80,443 192.168.1.10
  portscan -p common -banner scanme.nmap.org
  portscan -p all -workers 500 -timeout 300ms 192.168.1.10
  portscan -json -p 1-1024 localhost > resultat.json

Options :
`

// Codes de sortie.
const (
	exitOK          = 0
	exitError       = 1
	exitUsage       = 2
	exitInterrupted = 130
)

// errReported signale une erreur déjà affichée (par le paquet flag).
var errReported = errors.New("erreur déjà affichée")

type config struct {
	host    string
	ports   string
	timeout time.Duration
	workers int
	banner  bool
	json    bool
	verbose bool
}

func main() {
	// Ctrl+C annule le contexte : le scan s'arrête et affiche ce qu'il a déjà trouvé.
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	os.Exit(run(ctx, os.Args[1:], os.Stdout, os.Stderr))
}

func run(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	cfg, err := parseArgs(args, stderr)
	switch {
	case errors.Is(err, flag.ErrHelp):
		return exitOK
	case errors.Is(err, errReported):
		return exitUsage
	case err != nil:
		fmt.Fprintf(stderr, "erreur : %v\n", err)
		return exitUsage
	}

	ports, err := scanner.ParsePorts(cfg.ports)
	if err != nil {
		fmt.Fprintf(stderr, "erreur : %v\n", err)
		return exitUsage
	}

	ip, err := scanner.Resolve(ctx, cfg.host)
	if err != nil {
		fmt.Fprintf(stderr, "erreur : %v\n", err)
		return exitError
	}

	workers := min(cfg.workers, len(ports))
	if !cfg.json {
		target := cfg.host
		if target != ip.String() {
			target += " (" + ip.String() + ")"
		}
		fmt.Fprintf(stdout, "Scan de %s : %d port(s), %d workers, délai %s\n\n",
			target, len(ports), workers, cfg.timeout)
	}

	progress := newProgress(stderr, len(ports), !cfg.json && isTerminal(stderr))
	start := time.Now()
	results, err := scanner.Scan(ctx, ip, ports, scanner.Options{
		Timeout:  cfg.timeout,
		Workers:  workers,
		Banner:   cfg.banner,
		OnResult: progress.update,
	})
	elapsed := time.Since(start)
	progress.clear()

	interrupted := errors.Is(err, context.Canceled)
	if err != nil && !interrupted {
		fmt.Fprintf(stderr, "erreur : %v\n", err)
		return exitError
	}

	rep := report{
		host:        cfg.host,
		ip:          ip.String(),
		portsTotal:  len(ports),
		results:     results,
		elapsed:     elapsed,
		interrupted: interrupted,
		verbose:     cfg.verbose,
	}
	if cfg.json {
		err = rep.writeJSON(stdout)
	} else {
		err = rep.writeText(stdout)
	}
	if err != nil {
		fmt.Fprintf(stderr, "erreur : %v\n", err)
		return exitError
	}

	if interrupted {
		fmt.Fprintln(stderr, "Scan interrompu : les résultats sont partiels.")
		return exitInterrupted
	}
	return exitOK
}

func parseArgs(args []string, stderr io.Writer) (config, error) {
	var cfg config
	fs := flag.NewFlagSet("portscan", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() {
		fmt.Fprint(stderr, usage)
		fs.PrintDefaults()
	}
	fs.StringVar(&cfg.ports, "p", "1-1024", `ports à scanner : "80", "22,80,443", "8000-8100", "common" ou "all"`)
	fs.DurationVar(&cfg.timeout, "timeout", scanner.DefaultTimeout, "délai maximum par port (ex. 300ms, 2s)")
	fs.IntVar(&cfg.workers, "workers", scanner.DefaultWorkers, "nombre de ports testés en même temps")
	fs.BoolVar(&cfg.banner, "banner", false, "lire la bannière des services ouverts (logiciel, version…)")
	fs.BoolVar(&cfg.json, "json", false, "afficher le résultat au format JSON")
	fs.BoolVar(&cfg.verbose, "v", false, "afficher aussi les ports fermés et filtrés")

	// Le paquet flag s'arrête au premier argument qui n'est pas une option.
	// On reprend l'analyse après chaque argument pour accepter aussi
	// « portscan localhost -p 80 ».
	var positional []string
	rest := args
	for {
		if err := fs.Parse(rest); err != nil {
			if errors.Is(err, flag.ErrHelp) {
				return cfg, err
			}
			return cfg, errReported
		}
		rest = fs.Args()
		if len(rest) == 0 {
			break
		}
		positional = append(positional, rest[0])
		rest = rest[1:]
	}

	switch {
	case len(positional) == 0:
		fs.Usage()
		return cfg, errReported
	case len(positional) > 1:
		return cfg, fmt.Errorf("un seul hôte attendu, reçu : %q", positional)
	case cfg.timeout <= 0:
		return cfg, fmt.Errorf("le délai (-timeout) doit être positif")
	case cfg.workers < 1:
		return cfg, fmt.Errorf("il faut au moins 1 worker (-workers)")
	}
	cfg.host = positional[0]
	return cfg, nil
}

// isTerminal indique si w est un terminal (et non un fichier ou un pipe).
func isTerminal(w io.Writer) bool {
	f, ok := w.(*os.File)
	if !ok {
		return false
	}
	info, err := f.Stat()
	return err == nil && info.Mode()&os.ModeCharDevice != 0
}
