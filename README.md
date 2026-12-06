# Scanner de ports en Go

[![CI](https://github.com/m-boukoura/Scanner-de-ports-en-go/actions/workflows/ci.yml/badge.svg)](https://github.com/m-boukoura/Scanner-de-ports-en-go/actions/workflows/ci.yml)

`portscan` est un scanner de ports TCP en ligne de commande, écrit en Go sans aucune dépendance externe.
Il teste des centaines de ports en parallèle, indique lesquels sont ouverts, fermés ou filtrés,
et peut lire la bannière des services pour identifier le logiciel qui tourne derrière.

```text
$ portscan -p common -banner scanme.nmap.org
Scan de scanme.nmap.org (45.33.32.156) : 38 port(s), 38 workers, délai 500ms

PORT     ÉTAT     SERVICE   LATENCE    BANNIÈRE
22/tcp   ouvert   ssh       206.8 ms   SSH-2.0-OpenSSH_6.6.1p1 Ubuntu-2ubuntu2.13
80/tcp   ouvert   http      204.5 ms   HTTP/1.1 200 OK (Apache/2.4.7 (Ubuntu))

2 ouvert(s), 0 fermé(s), 36 filtré(s) — 38/38 port(s) scanné(s) en 944ms
```

## Fonctionnalités

- **Scan concurrent** : un pool de goroutines (200 par défaut) teste les ports en parallèle.
- **Sélection de ports souple** : un port (`80`), une liste (`22,80,443`), une plage (`8000-8100`),
  les ports courants (`common`), tous les ports (`all`), ou un mélange (`common,8000-8100`).
- **Trois états** : `ouvert`, `fermé` (la machine refuse la connexion) ou `filtré` (aucune réponse, pare-feu probable).
- **Lecture de bannière** (`-banner`) : récupère la présentation du service (SSH, FTP, SMTP…)
  et interroge les serveurs web silencieux avec une requête HTTP `HEAD`.
- **Sortie JSON** (`-json`) pour exploiter le résultat dans un autre programme.
- **Interruption propre** : `Ctrl+C` arrête le scan et affiche les résultats déjà obtenus.
- **Barre de progression** dans le terminal.
- Aucune dépendance : uniquement la bibliothèque standard de Go.

## Installation

Il faut [Go](https://go.dev/dl/) 1.23 ou plus récent.

```bash
go install github.com/m-boukoura/Scanner-de-ports-en-go/cmd/portscan@latest
```

Ou depuis les sources :

```bash
git clone https://github.com/m-boukoura/Scanner-de-ports-en-go.git
cd Scanner-de-ports-en-go
go build -o portscan ./cmd/portscan      # sous Windows : -o portscan.exe
```

## Utilisation

```text
portscan [options] <hôte>
```

L'hôte peut être un nom (`localhost`, `example.com`) ou une adresse IPv4/IPv6.
Les options peuvent être placées avant ou après l'hôte.

| Option        | Défaut   | Description                                                        |
|---------------|----------|--------------------------------------------------------------------|
| `-p`          | `1-1024` | ports à scanner : `80`, `22,80,443`, `8000-8100`, `common`, `all` |
| `-timeout`    | `500ms`  | délai maximum d'attente par port (`300ms`, `2s`…)                  |
| `-workers`    | `200`    | nombre de ports testés en même temps                               |
| `-banner`     | non      | lire la bannière des services ouverts                              |
| `-json`       | non      | afficher le résultat au format JSON                                |
| `-v`          | non      | afficher aussi les ports fermés et filtrés                         |
| `-h`          |          | afficher l'aide                                                    |

### Exemples

```bash
# Les 1024 premiers ports de sa propre machine
portscan localhost

# Quelques ports précis sur une machine du réseau local
portscan -p 22,80,443,3389 192.168.1.10

# Tous les ports, plus vite (plus de workers, délai plus court)
portscan -p all -workers 1000 -timeout 300ms 192.168.1.10

# Résultat en JSON, enregistré dans un fichier
portscan -json -p common -banner localhost > resultat.json
```

Exemple de sortie JSON :

```json
{
  "host": "scanme.nmap.org",
  "ip": "45.33.32.156",
  "ports_scanned": 38,
  "ports_total": 38,
  "duration_ms": 944,
  "interrupted": false,
  "results": [
    {
      "port": 22,
      "state": "open",
      "service": "ssh",
      "banner": "SSH-2.0-OpenSSH_6.6.1p1 Ubuntu-2ubuntu2.13",
      "latency_ms": 206.8
    },
    {
      "port": 80,
      "state": "open",
      "service": "http",
      "banner": "HTTP/1.1 200 OK (Apache/2.4.7 (Ubuntu))",
      "latency_ms": 204.5
    }
  ]
}
```

Codes de sortie : `0` succès, `1` erreur (hôte introuvable…), `2` mauvaise utilisation, `130` scan interrompu.

## Comment ça marche

`portscan` réalise un **scan par connexion TCP complète** (*TCP connect scan*) : pour chaque port,
il essaie d'ouvrir une vraie connexion, exactement comme le ferait un navigateur ou un client SSH.

- La connexion **réussit** (poignée de main `SYN` → `SYN/ACK` → `ACK`) : un service écoute, le port est **ouvert**.
- La machine répond par un **`RST`** : rien n'écoute, le port est **fermé**.
- **Aucune réponse** avant le délai : un pare-feu ignore sans doute la demande, le port est **filtré**.

Ce type de scan ne demande aucun droit administrateur (contrairement au scan `SYN` de Nmap),
mais il est plus visible : chaque connexion ouverte peut apparaître dans les journaux de la cible.

Pour aller vite, les ports sont distribués via un *channel* à un groupe de goroutines (*worker pool*) ;
une seule goroutine collecte les résultats, puis ils sont triés par numéro de port.
Le `context` de Go permet d'interrompre proprement toutes les connexions en cours lors d'un `Ctrl+C`.

## Structure du projet

```text
.
├── cmd/portscan/          # la commande : options, affichage texte/JSON, progression
│   ├── main.go
│   ├── output.go
│   └── main_test.go
├── internal/scanner/      # le moteur de scan, réutilisable
│   ├── scanner.go         # résolution DNS, worker pool, état des ports
│   ├── banner.go          # lecture et nettoyage des bannières
│   ├── ports.go           # analyse de la liste de ports (-p)
│   ├── services.go        # ports courants et noms de services
│   └── *_test.go
└── .github/workflows/ci.yml  # tests automatiques sur Linux, Windows et macOS
```

## Tests

```bash
go test ./...
```

Les tests démarrent de faux services sur `127.0.0.1` (serveur qui envoie une bannière SSH,
serveur web silencieux…) : ils ne dépendent ni du réseau ni d'une machine extérieure.

## ⚠️ Usage responsable

Scanner les ports d'une machine sans autorisation peut être illégal (en France, article 323-1
du Code pénal et suivants) et est souvent interdit par les conditions d'utilisation des hébergeurs.
N'utilisez cet outil que sur **vos propres machines** ou sur celles pour lesquelles vous avez
une **autorisation explicite**. Pour s'entraîner, le projet Nmap met à disposition
[`scanme.nmap.org`](http://scanme.nmap.org/), qu'on peut scanner avec modération.

## Licence

Distribué sous licence MIT : voir [LICENSE](LICENSE).
