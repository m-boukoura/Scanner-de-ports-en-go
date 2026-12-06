package scanner

import (
	"fmt"
	"slices"
	"strconv"
	"strings"
)

// Bornes des numéros de port TCP.
const (
	MinPort = 1
	MaxPort = 65535
)

// ParsePorts transforme une spécification de ports en une liste triée et sans doublons.
//
// Formats acceptés, combinables avec des virgules :
//
//	"80"         un port seul
//	"8000-8100"  une plage (bornes incluses)
//	"common"     les ports les plus courants (voir CommonPorts)
//	"all"        tous les ports, de 1 à 65535
//
// Exemple : "22,80,443,8000-8100,common".
func ParsePorts(spec string) ([]int, error) {
	spec = strings.TrimSpace(spec)
	if spec == "" {
		return nil, fmt.Errorf("aucun port indiqué")
	}

	seen := make(map[int]bool)
	var ports []int
	add := func(lo, hi int) {
		for p := lo; p <= hi; p++ {
			if !seen[p] {
				seen[p] = true
				ports = append(ports, p)
			}
		}
	}

	for _, part := range strings.Split(spec, ",") {
		part = strings.TrimSpace(part)
		switch strings.ToLower(part) {
		case "":
			return nil, fmt.Errorf("élément vide dans la liste de ports %q", spec)
		case "all":
			add(MinPort, MaxPort)
		case "common":
			for _, p := range CommonPorts() {
				add(p, p)
			}
		default:
			lo, hi, err := parseRange(part)
			if err != nil {
				return nil, err
			}
			add(lo, hi)
		}
	}

	slices.Sort(ports)
	return ports, nil
}

// parseRange lit "N" ou "A-B" et renvoie les bornes de la plage.
func parseRange(s string) (lo, hi int, err error) {
	start, end, isRange := strings.Cut(s, "-")
	if !isRange {
		p, err := parsePort(s)
		return p, p, err
	}
	if lo, err = parsePort(start); err != nil {
		return 0, 0, err
	}
	if hi, err = parsePort(end); err != nil {
		return 0, 0, err
	}
	if lo > hi {
		return 0, 0, fmt.Errorf("plage %q invalide : le début est après la fin", s)
	}
	return lo, hi, nil
}

func parsePort(s string) (int, error) {
	s = strings.TrimSpace(s)
	n, err := strconv.Atoi(s)
	if err != nil {
		return 0, fmt.Errorf("port %q invalide : un nombre est attendu", s)
	}
	if n < MinPort || n > MaxPort {
		return 0, fmt.Errorf("port %d hors limites (%d-%d)", n, MinPort, MaxPort)
	}
	return n, nil
}
