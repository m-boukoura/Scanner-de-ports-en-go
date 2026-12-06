package scanner

import (
	"maps"
	"slices"
)

// services associe les ports les plus courants au service qu'on y trouve habituellement.
// Ce n'est qu'une indication : rien n'empêche un serveur d'utiliser un autre port.
var services = map[int]string{
	20:    "ftp-data",
	21:    "ftp",
	22:    "ssh",
	23:    "telnet",
	25:    "smtp",
	53:    "dns",
	80:    "http",
	110:   "pop3",
	111:   "rpcbind",
	135:   "msrpc",
	139:   "netbios-ssn",
	143:   "imap",
	389:   "ldap",
	443:   "https",
	445:   "smb",
	465:   "smtps",
	587:   "submission",
	631:   "ipp",
	636:   "ldaps",
	993:   "imaps",
	995:   "pop3s",
	1433:  "mssql",
	1521:  "oracle",
	1723:  "pptp",
	2049:  "nfs",
	2375:  "docker",
	3306:  "mysql",
	3389:  "rdp",
	5432:  "postgresql",
	5900:  "vnc",
	5985:  "winrm",
	6379:  "redis",
	8000:  "http-alt",
	8080:  "http-proxy",
	8443:  "https-alt",
	9200:  "elasticsearch",
	11211: "memcached",
	27017: "mongodb",
}

// ServiceName renvoie le nom du service habituellement associé au port,
// ou une chaîne vide si le port n'est pas connu.
func ServiceName(port int) string {
	return services[port]
}

// CommonPorts renvoie, triés, les ports courants utilisés par la spécification "common".
func CommonPorts() []int {
	return slices.Sorted(maps.Keys(services))
}
