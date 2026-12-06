package scanner

import (
	"slices"
	"testing"
)

func TestParsePorts(t *testing.T) {
	tests := []struct {
		spec string
		want []int
	}{
		{"80", []int{80}},
		{"22,80,443", []int{22, 80, 443}},
		{"1-3", []int{1, 2, 3}},
		{"443, 22 ,80", []int{22, 80, 443}},
		{"80,22,80,21-23", []int{21, 22, 23, 80}},
		{"65535", []int{65535}},
	}
	for _, tt := range tests {
		got, err := ParsePorts(tt.spec)
		if err != nil {
			t.Errorf("ParsePorts(%q) : erreur inattendue %v", tt.spec, err)
			continue
		}
		if !slices.Equal(got, tt.want) {
			t.Errorf("ParsePorts(%q) = %v, attendu %v", tt.spec, got, tt.want)
		}
	}
}

func TestParsePortsKeywords(t *testing.T) {
	all, err := ParsePorts("ALL")
	if err != nil {
		t.Fatal(err)
	}
	if len(all) != MaxPort || all[0] != 1 || all[len(all)-1] != MaxPort {
		t.Errorf(`"all" : %d ports de %d à %d, attendu 1 à %d`, len(all), all[0], all[len(all)-1], MaxPort)
	}

	common, err := ParsePorts("common")
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(common, CommonPorts()) {
		t.Errorf(`"common" = %v, attendu %v`, common, CommonPorts())
	}

	mixed, err := ParsePorts("common,22,60000")
	if err != nil {
		t.Fatal(err)
	}
	if len(mixed) != len(common)+1 || mixed[len(mixed)-1] != 60000 {
		t.Errorf(`"common,22,60000" = %v : doublon ou port manquant`, mixed)
	}
}

func TestParsePortsErrors(t *testing.T) {
	for _, spec := range []string{"", " ", "0", "65536", "-1", "abc", "10-5", "1-2-3", "80,", ",80", "80-", "-80"} {
		if got, err := ParsePorts(spec); err == nil {
			t.Errorf("ParsePorts(%q) = %v, une erreur était attendue", spec, got)
		}
	}
}

func TestCommonPortsSortedWithServices(t *testing.T) {
	ports := CommonPorts()
	if !slices.IsSorted(ports) {
		t.Errorf("CommonPorts() n'est pas trié : %v", ports)
	}
	for _, p := range ports {
		if ServiceName(p) == "" {
			t.Errorf("le port courant %d n'a pas de nom de service", p)
		}
	}
	if ServiceName(22) != "ssh" || ServiceName(4) != "" {
		t.Errorf("ServiceName : résultats inattendus")
	}
}
