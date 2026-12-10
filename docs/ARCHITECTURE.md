# Architecture NetKit

## Vue d'ensemble

```
main.go                      wails.Run, options fenêtre, version (ldflags -X main.version=…)
app.go                       struct App : façade exposée au frontend (méthodes ci-dessous), câblage
internal/core                Manager de moniteurs, Emitter d'événements, Notifier natif (beeep)   [écrit]
internal/config              config.json dans os.UserConfigDir()/NetKit                           [écrit]
internal/modules/dnsprop     propagation DNS : requêtes multi-résolveurs, moniteur à intervalle
internal/modules/ping        ping ICMP (pro-bing) ou TCP, flux de paquets et stats
internal/update              vérification et application des mises à jour (GitHub Releases, go-selfupdate)
frontend/                    Svelte 5 + Vite + TS ; pages Home, DnsPropagation, Ping, Settings
.github/workflows            build macOS (.app, .dmg ou .zip) et Windows (installeur NSIS, .zip) sur tag
```

Principe : un module Go ne connaît ni Wails ni le frontend. Il reçoit un `core.Emitter` (événements vers l'UI)
et un `*core.Notifier` (notifications natives). `app.go` fait le lien. Un moniteur implémente `core.Monitor`
(`Info()`, `Stop()`) et s'enregistre dans `core.Manager`, qui pousse `monitors:changed` à chaque changement.

Bibliothèques retenues : `github.com/miekg/dns`, `github.com/prometheus-community/pro-bing`,
`github.com/gen2brain/beeep`, `github.com/creativeprojects/go-selfupdate`, `github.com/google/uuid`.

## Contrat d'API : méthodes de `App` (liées au JS par Wails, `window.go.main.App.*`)

Les signatures sont contractuelles : le frontend est écrit contre elles avant la génération des bindings.
Les erreurs Go `error` deviennent des rejets de promesse côté JS.

```go
// Général
GetVersion() string
GetConfig() config.Config
SaveConfig(cfg config.Config) error
TestNotification() error

// Moniteurs (tous types)
ListMonitors() []core.MonitorInfo
StopMonitor(id string)          // arrête, le moniteur reste listé avec status "stopped"
RemoveMonitor(id string)        // arrête et retire de la liste

// Propagation DNS
DNSResolvers() []dnsprop.Resolver
DNSQuery(domain, qtype, expected string) (dnsprop.Run, error)                  // une passe, sans moniteur
DNSStartMonitor(domain, qtype, expected string, intervalSec int) (core.MonitorInfo, error)
DNSLastRun(monitorID string) (dnsprop.Run, error)

// Ping
PingStart(target string, intervalMs int, proto string, port int) (core.MonitorInfo, error) // proto "icmp" | "tcp"
PingStats(monitorID string) (ping.Stats, error)

// Mise à jour
CheckUpdate() update.Info
ApplyUpdate() error             // télécharge, remplace l'exécutable ; l'UI demande ensuite de relancer
```

## Contrat d'événements (Wails `EventsEmit` → `EventsOn` côté JS)

| Événement           | Données                                   | Quand |
|---------------------|-------------------------------------------|-------|
| `monitors:changed`  | `core.MonitorInfo[]`                      | ajout, arrêt, changement de statut ou de détail |
| `dnsprop:run`       | `{ monitorId: string, run: dnsprop.Run }` | après chaque passe d'un moniteur DNS |
| `ping:packet`       | `{ monitorId: string, packet: ping.Packet }` | à chaque réponse ou perte |
| `ping:stats`        | `{ monitorId: string, stats: ping.Stats }`   | au plus une fois par seconde |
| `update:available`  | `update.Info`                             | au démarrage si une version plus récente existe |
| `notification`      | `{ title: string, body: string }`         | miroir de chaque notification native, pour un toast dans l'UI |

## Types (JSON tel que vu par le frontend ; tags `json` en camelCase)

```ts
// core
type MonitorInfo = { id: string; kind: "dnsprop" | "ping"; label: string;
  status: "running" | "converged" | "stopped" | "error"; detail: string; startedAt: string; updatedAt: string }

// config
type Config = { githubRepo: string; githubToken: string; checkUpdatesOnStartup: boolean;
  notifications: boolean; dnsIntervalSec: number; pingIntervalMs: number }

// dnsprop
type Resolver = { name: string; addr: string; country: string }           // addr = IP, port 53 implicite
type DNSResult = { resolver: Resolver; answers: string[]; ttl: number; rttMs: number; error: string;
  state: "match" | "mismatch" | "nodata" | "error" }
type DNSRun = { at: string; domain: string; type: string; expected: string; results: DNSResult[];
  upToDate: number; total: number; converged: boolean }

// ping
type Packet = { seq: number; rttMs: number; ttl: number; at: string; lost: boolean }
type Stats = { target: string; ip: string; proto: string; sent: number; recv: number; lossPct: number;
  lastMs: number; minMs: number; avgMs: number; maxMs: number; jitterMs: number; consecutiveLost: number }

// update
type UpdateInfo = { current: string; latest: string; available: boolean; url: string; notes: string;
  error: string; checkedAt: string }
```

## Règles métier

Propagation DNS
- Résolveurs par défaut (22, tous ouverts aux tiers ; les résolveurs de FAI comme Orange, Free, SFR ou Bouygues
  ne répondent qu'à leurs clients et sont exclus) : Cloudflare 1.1.1.1, Google 8.8.8.8, Quad9 9.9.9.9,
  OpenDNS 208.67.222.222, AdGuard 94.140.14.14, DNS.SB 185.222.222.222, Comodo 8.26.56.26, CleanBrowsing 185.228.168.9,
  Control D 76.76.2.0, NextDNS 45.90.28.0, Hurricane Electric 74.82.42.42, Neustar UltraDNS 156.154.70.1,
  Dyn 216.146.35.35, CIRA 149.112.121.10, Deutsche Telekom 194.25.0.60, CZ.NIC 193.17.47.1, Gcore 95.85.95.85,
  OpenNIC 94.247.43.254, Yandex 77.88.8.8, NTT 129.250.35.250, Quad101 101.101.101.101, 114DNS 114.114.114.114.
  Chaque entrée porte un pays ou « Anycast ».
- Requêtes en parallèle, délai 3 s, UDP puis repli TCP si tronqué. `state` : `match` si une réponse égale
  `expected` (comparaison insensible à la casse, point final ignoré) ; `mismatch` sinon ; `nodata` si aucune
  réponse ; `error` sur délai ou erreur. Sans `expected`, `match` signifie « identique à la réponse majoritaire ».
- `converged` : tous les résolveurs sans `error` sont `match`, et au moins un résultat existe.
- Le moniteur lance une passe immédiatement puis à chaque intervalle. À la convergence : notification
  « Propagation terminée : <domaine> <type> », statut `converged`, le moniteur s'arrête de lui-même.
- `detail` d'un moniteur DNS : « 14 / 20 résolveurs à jour ».

Ping
- ICMP via pro-bing. `SetPrivileged(true)` sur Windows, `false` ailleurs. Si le démarrage échoue pour
  cause de droits, l'erreur retournée commence par « privilèges : » pour que l'UI propose le mode TCP.
- TCP : `net.DialTimeout` sur `host:port`, délai 3 s, le RTT est le temps de connexion.
- Perte : un paquet sans réponse après `max(2×intervalle, 2 s)` est émis `lost: true`.
- Notification quand `consecutiveLost` atteint 5 (« <cible> ne répond plus »), et une seule fois au retour
  (« <cible> répond de nouveau »). `jitterMs` = moyenne des écarts absolus entre RTT consécutifs.
- `detail` : « 12,4 ms moy. · 0 % de perte ».

Mise à jour
- Dépôt GitHub lu dans la config (`githubRepo`, `githubToken` optionnel). Vide : `CheckUpdate` renvoie
  `error: "aucun dépôt configuré"` sans appel réseau.
- Version courante : variable `main.version`, « dev » par défaut ; une version « dev » ne propose jamais de mise à jour.
- Noms d'assets attendus par go-selfupdate : `NetKit_darwin_arm64.zip`, `NetKit_darwin_amd64.zip`,
  `NetKit_windows_amd64.zip`, chacun contenant l'exécutable seul (`NetKit` ou `NetKit.exe`). L'installeur Windows
  et le `.dmg` macOS servent à la première installation et ne sont pas lus par l'updater.
- `ApplyUpdate` remplace l'exécutable en place (dans `NetKit.app/Contents/MacOS/` sur macOS). Sur macOS,
  re-signer ad hoc après remplacement : `codesign --force --deep --sign - <app>` (ignorer l'erreur si `codesign` manque).

Fenêtre
- 1280×860 par défaut, min 960×640, titre « NetKit ». À la fermeture, si `Manager.ActiveCount() > 0`, boîte de
  dialogue native « Des surveillances sont en cours. Quitter quand même ? » ; annuler garde la fenêtre.
- Au démarrage : si `checkUpdatesOnStartup`, `CheckUpdate` en arrière-plan et `update:available` si besoin.

## Frontend

- Thème des maquettes : fond `#0E1217`, barre latérale `#121820`, panneaux `#171E27`, bordures `#263040`,
  texte `#E8EEF4`, atténué `#9AA7B5`, accent `#35C9A5`, avertissement `#F2A93B`, erreur `#F06A6A`, info `#5AA9F5`.
  Police Inter pour l'interface, JetBrains Mono pour toute donnée réseau, via des piles de polices système
  (`Inter, system-ui, sans-serif` et `"JetBrains Mono", ui-monospace, Menlo, Consolas, monospace`) : aucun téléchargement ni appel réseau au runtime.
- Structure : barre latérale à gauche (logo, navigation Accueil / Propagation DNS / Ping & traceroute / Réglages,
  section « Autres outils » grisée « bientôt », badge « N surveillances actives »), contenu à droite.
- Pages : `Home` (moniteurs en cours sous forme de cartes, catalogue, journal des dernières exécutions en
  mémoire), `DnsPropagation` (formulaire, 4 compteurs, tableau des résolveurs, courbe de convergence SVG),
  `Ping` (formulaire, 5 compteurs, graphe de latence SVG des 120 derniers paquets, bandeau « ICMP indisponible,
  passer en TCP » le cas échéant), `Settings` (version, bouton « Vérifier les mises à jour », bandeau de mise à jour
  avec notes et bouton « Installer et relancer », dépôt GitHub, jeton, notifications avec bouton de test, intervalles).
- `frontend/src/lib/api.ts` encapsule les bindings `../wailsjs/go/main/App` et `../wailsjs/runtime`. Quand
  `window.go` est absent (page ouverte dans un navigateur via `npm run dev`), il bascule sur un mock qui simule
  une propagation et un ping, pour pouvoir développer et vérifier l'UI sans Wails.
- Un toast en bas à droite affiche chaque événement `notification`.
