package main

import (
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/m-boukoura/Scanner-de-ports-en-go/internal/scanner"
)

// report rassemble tout ce qu'il faut pour afficher le résultat d'un scan.
type report struct {
	host        string
	ip          string
	portsTotal  int
	results     []scanner.Result
	elapsed     time.Duration
	interrupted bool
	verbose     bool // inclure les ports fermés et filtrés
}

// visible renvoie les résultats à afficher : les ports ouverts, ou tous en mode verbeux.
func (r report) visible() []scanner.Result {
	if r.verbose {
		return r.results
	}
	var open []scanner.Result
	for _, res := range r.results {
		if res.State == scanner.Open {
			open = append(open, res)
		}
	}
	return open
}

// writeText affiche le résultat sous forme de tableau lisible.
func (r report) writeText(w io.Writer) error {
	rows := r.visible()
	if len(rows) == 0 {
		fmt.Fprintln(w, "Aucun port ouvert trouvé.")
	} else {
		tw := tabwriter.NewWriter(w, 0, 0, 3, ' ', 0)
		fmt.Fprintln(tw, "PORT\tÉTAT\tSERVICE\tLATENCE\tBANNIÈRE")
		for _, res := range rows {
			fmt.Fprintf(tw, "%d/tcp\t%s\t%s\t%s\t%s\n",
				res.Port, res.State.Label(), orDash(res.Service), formatLatency(res.Latency), res.Banner)
		}
		if err := tw.Flush(); err != nil {
			return err
		}
	}

	counts := make(map[scanner.State]int)
	for _, res := range r.results {
		counts[res.State]++
	}
	_, err := fmt.Fprintf(w, "\n%d ouvert(s), %d fermé(s), %d filtré(s) — %d/%d port(s) scanné(s) en %s\n",
		counts[scanner.Open], counts[scanner.Closed], counts[scanner.Filtered],
		len(r.results), r.portsTotal, r.elapsed.Round(time.Millisecond))
	return err
}

type jsonPort struct {
	Port      int     `json:"port"`
	State     string  `json:"state"`
	Service   string  `json:"service,omitempty"`
	Banner    string  `json:"banner,omitempty"`
	LatencyMS float64 `json:"latency_ms"`
}

type jsonReport struct {
	Host         string     `json:"host"`
	IP           string     `json:"ip"`
	PortsScanned int        `json:"ports_scanned"`
	PortsTotal   int        `json:"ports_total"`
	DurationMS   int64      `json:"duration_ms"`
	Interrupted  bool       `json:"interrupted"`
	Results      []jsonPort `json:"results"`
}

// writeJSON écrit le résultat au format JSON, pour être exploité par un autre programme.
func (r report) writeJSON(w io.Writer) error {
	out := jsonReport{
		Host:         r.host,
		IP:           r.ip,
		PortsScanned: len(r.results),
		PortsTotal:   r.portsTotal,
		DurationMS:   r.elapsed.Milliseconds(),
		Interrupted:  r.interrupted,
		Results:      []jsonPort{},
	}
	for _, res := range r.visible() {
		out.Results = append(out.Results, jsonPort{
			Port:      res.Port,
			State:     string(res.State),
			Service:   res.Service,
			Banner:    res.Banner,
			LatencyMS: float64(res.Latency.Microseconds()) / 1000,
		})
	}
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(out)
}

func orDash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}

func formatLatency(d time.Duration) string {
	return fmt.Sprintf("%.1f ms", float64(d.Microseconds())/1000)
}

// progress affiche l'avancement du scan sur une seule ligne, réécrite sur place.
type progress struct {
	w       io.Writer
	total   int
	done    int
	enabled bool
	last    time.Time
}

func newProgress(w io.Writer, total int, enabled bool) *progress {
	return &progress{w: w, total: total, enabled: enabled}
}

func (p *progress) update(scanner.Result) {
	p.done++
	if !p.enabled {
		return
	}
	// On limite le rafraîchissement à 10 par seconde pour ne pas ralentir le terminal.
	if p.done < p.total && time.Since(p.last) < 100*time.Millisecond {
		return
	}
	p.last = time.Now()
	fmt.Fprintf(p.w, "\rProgression : %d/%d (%d %%)", p.done, p.total, p.done*100/p.total)
}

// clear efface la ligne de progression.
func (p *progress) clear() {
	if p.enabled {
		fmt.Fprint(p.w, "\r"+strings.Repeat(" ", 40)+"\r")
	}
}
