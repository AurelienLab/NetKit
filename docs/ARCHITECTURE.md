# Architecture NetKit

## Vue d'ensemble

```
main.go                      wails.Run, options fenêtre, version (ldflags -X main.version=…)
app.go                       struct App : façade exposée au frontend (méthodes ci-dessous), câblage
internal/core                Manager de moniteurs, Emitter d'événements, Notifier natif (beeep)   [écrit]
internal/config              config.json dans os.UserConfigDir()/NetKit                           [écrit]
internal/modules/dnsprop     propagation DNS : requêtes multi-résolveurs, moniteur à intervalle
internal/modules/ping        ping ICMP (pro-bing) ou TCP, flux de paquets et stats
internal/modules/dnsinspect  inspecteur DNS : tous les enregistrements d'un domaine en une passe (v0.2.0)
internal/modules/whois       whois / RDAP : domaine, IP, ASN (v0.2.0)
internal/modules/tlscert     certificat TLS : chaîne, validité, protocole négocié (v0.2.0)
internal/update              vérification et application des mises à jour (GitHub Releases, go-selfupdate)
frontend/                    Svelte 5 + Vite + TS ; pages Home, DnsPropagation, Ping, DnsInspector, Whois, TlsCert, Settings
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

// Outils ponctuels v0.2.0 (une requête, un rapport ; aucun moniteur, aucun événement)
DNSInspect(domain, resolverAddr string) (dnsinspect.Report, error)   // resolverAddr "" = Cloudflare 1.1.1.1
WhoisLookup(query string) (whois.Report, error)                      // domaine, IP ou "AS13335"
TLSInspect(host string, port int, serverName string) (tlscert.Report, error) // port 0 = 443, serverName "" = host
```

Les trois méthodes ci-dessus bloquent le temps de la requête (délai global 15 s) et renvoient une `error`
uniquement pour une entrée invalide ou un échec total ; un échec partiel (un type DNS en erreur, un certificat
invalide) est décrit dans le rapport, pas en erreur. Le frontend mémorise les rapports de la session.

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

// dnsinspect
type DNSRecord = { type: string; name: string; ttl: number; value: string; priority: number } // priority : MX, sinon 0
type DNSTypeResult = { type: string; name: string; records: DNSRecord[]; rttMs: number; error: string;
  status: "ok" | "nodata" | "nxdomain" | "error" }
type DNSReport = { at: string; domain: string; resolverAddr: string; results: DNSTypeResult[];
  ptr: Record<string, string>; dnssec: boolean; totalMs: number }

// whois
type WhoisDomain = { name: string; handle: string; status: string[]; registrar: string; registrarUrl: string;
  created: string; updated: string; expires: string; nameservers: string[]; dnssec: boolean; registrant: string }
type WhoisIP = { start: string; end: string; cidr: string; name: string; handle: string; country: string;
  org: string; rir: string; abuse: string; asn: number; asnName: string }
type WhoisASN = { number: number; name: string; country: string; rir: string; org: string }
type WhoisReport = { at: string; query: string; kind: "domain" | "ip" | "asn"; source: "rdap" | "whois";
  server: string; domain: WhoisDomain | null; ip: WhoisIP | null; asn: WhoisASN | null; raw: string; warning: string }

// tlscert
type TLSCert = { subject: string; subjectOrg: string; issuer: string; issuerOrg: string; serial: string;
  notBefore: string; notAfter: string; daysLeft: number; sans: string[]; sigAlg: string; keyAlg: string;
  keyBits: number; sha256: string; isCA: boolean }
type TLSReport = { at: string; host: string; port: number; serverName: string; ip: string; protocol: string;
  cipher: string; alpn: string; ocspStapled: boolean; chain: TLSCert[]; valid: boolean; verifyError: string;
  hostnameMatch: boolean; selfSigned: boolean; expired: boolean; daysLeft: number; handshakeMs: number }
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

Inspecteur DNS (`dnsinspect`, passif : requêtes au résolveur choisi uniquement)
- Types interrogés, dans cet ordre, en parallèle : A, AAAA, CNAME, MX, NS, TXT, SOA, CAA, puis `DMARC`
  (type d'affichage pour le TXT de `_dmarc.<domaine>`, `name` = `_dmarc.<domaine>`). `dnssec` = la réponse
  DNSKEY du domaine contient au moins un enregistrement. Un `DNSTypeResult` par type, même vide.
- Même transport que dnsprop (UDP, délai 3 s, repli TCP si tronqué). `status` : `ok` si au moins un
  enregistrement, `nodata` si réponse vide (NOERROR), `nxdomain`, `error` sur délai ou erreur réseau.
- `value` : représentation texte de la rdata telle que `dig` l'affiche (TXT entre guillemets, concaténé si
  plusieurs chaînes ; MX `priority` séparée, `value` = hôte ; SOA « mname rname serial refresh retry expire
  minimum » ; CAA « flags tag "value" »). `name` = nom réellement répondu (ex. alias suivi pour un CNAME).
- `ptr` : pour chaque adresse A et AAAA, le PTR (`in-addr.arpa` / `ip6.arpa`) via le même résolveur ;
  absent de la map si aucun PTR. `resolverAddr` vide → 1.1.1.1 ; l'UI propose la liste de `DNSResolvers()`.
- Tests unitaires : formatage des rdata, cas nodata/nxdomain/erreur avec un serveur DNS local de test (miekg/dns).

Whois / RDAP (`whois`, passif : registres uniquement, jamais la cible)
- Détection : IP (v4/v6) → `kind: "ip"` ; `AS<n>` ou `as<n>` → `asn` ; sinon domaine (IDN converti en
  punycode avant la requête, affiché tel que saisi).
- RDAP d'abord. Bootstrap IANA (`https://data.iana.org/rdap/{dns,ipv4,ipv6,asn}.json`), mis en cache en mémoire
  pour la durée du processus, délai 10 s par appel HTTP, `User-Agent: NetKit`. Requête `<base>/domain/<nom>`,
  `<base>/ip/<ip>`, `<base>/autnum/<n>`. Suivre un lien `related` de type `application/rdap+json` vers le
  registrar une seule fois si la réponse du registre ne contient pas les événements d'expiration (thin registry).
- Repli WHOIS port 43 si le TLD n'a pas de serveur RDAP : `whois.iana.org` donne le serveur du TLD
  (`refer:`/`whois:`), puis requête à ce serveur, puis suivre un `Registrar WHOIS Server:` une fois.
  Délai 10 s par connexion. Le texte brut va dans `raw` ; les champs usuels sont extraits au mieux
  (Registrar, Creation Date, Registry Expiry Date, Updated Date, Name Server, Domain Status, DNSSEC) ;
  ce qui n'est pas reconnu reste vide, `warning` l'indique (« champs non reconnus, voir le texte brut »).
- RDAP : `registrar` = `fn` de la vCard de l'entité de rôle `registrar` ; `registrant` idem rôle `registrant`
  (souvent masqué : vide dans ce cas) ; `created/updated/expires` = événements `registration`, `last changed`,
  `expiration` en ISO 8601 ; `status` = tableau RDAP tel quel ; `dnssec` = `secureDNS.delegationSigned`.
- IP : `start/end` = `startAddress/endAddress`, `cidr` = premier `cidr0_cidrs` si présent sinon vide,
  `org` = `fn` de l'entité de rôle `registrant`, `abuse` = email de l'entité de rôle `abuse`, `rir` = déduit du
  serveur RDAP (arin, ripe, apnic, lacnic, afrinic). `asn/asnName` : Team Cymru par DNS
  (`<ip inversée>.origin.asn.cymru.com` TXT puis `AS<n>.asn.cymru.com` TXT, via 1.1.1.1) ; 0 et vide si échec.
- `raw` contient toujours quelque chose : le JSON RDAP indenté ou le texte WHOIS. Tests unitaires : détection du
  type de requête, parsing RDAP depuis des JSON de fixtures, parsing WHOIS depuis des textes de fixtures.

Certificat TLS (`tlscert`, une seule connexion sortante en lecture vers la cible, lancée explicitement)
- `net.Dialer` + `tls.Client`, délai 8 s, `InsecureSkipVerify: true` pour toujours obtenir la chaîne, ALPN
  proposé `h2, http/1.1`, SNI = `serverName`. Puis vérification séparée de la chaîne avec les racines système
  (`x509.Certificate.Verify` avec `DNSName: serverName`) : `valid` et `verifyError` (message Go, traduit si
  possible : expiré, inconnu, nom ne correspond pas).
- `hostnameMatch` = `VerifyHostname(serverName)` du certificat feuille sans erreur ; `selfSigned` = feuille
  émise par elle-même ; `expired` = `now` hors `[notBefore, notAfter]` de la feuille ; `daysLeft` = jours entiers
  avant `notAfter` de la feuille (négatif si expiré).
- `chain` = certificats présentés par le serveur dans l'ordre (feuille d'abord). `protocol` « TLS 1.3 »,
  `cipher` nom IANA (`tls.CipherSuiteName`), `alpn` négocié ou vide, `ocspStapled` = réponse OCSP présente,
  `ip` = adresse jointe, `handshakeMs` = durée de la poignée de main.
- `TLSCert` : `subject`/`issuer` = CN (sinon première composante du DN), `serial` hexadécimal avec « : »,
  `sha256` idem (empreinte du DER), `keyAlg` RSA / ECDSA / Ed25519, `keyBits` taille de clé (courbe pour ECDSA).
- Tests unitaires : serveur `httptest.NewTLSServer` auto-signé (selfSigned, valid=false), certificat expiré
  généré à la volée, extraction des champs.

Fenêtre
- 1280×860 par défaut, min 960×640, titre « NetKit ». À la fermeture, si `Manager.ActiveCount() > 0`, boîte de
  dialogue native « Des surveillances sont en cours. Quitter quand même ? » ; annuler garde la fenêtre.
- Au démarrage : si `checkUpdatesOnStartup`, `CheckUpdate` en arrière-plan et `update:available` si besoin.

## Frontend

- Thème des maquettes : fond `#0E1217`, barre latérale `#121820`, panneaux `#171E27`, bordures `#263040`,
  texte `#E8EEF4`, atténué `#9AA7B5`, accent `#35C9A5`, avertissement `#F2A93B`, erreur `#F06A6A`, info `#5AA9F5`.
  Police Inter pour l'interface, JetBrains Mono pour toute donnée réseau, via des piles de polices système
  (`Inter, system-ui, sans-serif` et `"JetBrains Mono", ui-monospace, Menlo, Consolas, monospace`) : aucun téléchargement ni appel réseau au runtime.
- Structure : barre latérale à gauche (logo, navigation Accueil / Propagation DNS / Ping & traceroute /
  Inspecteur DNS / Whois & RDAP / Certificat TLS / Réglages, section « Autres outils » grisée « bientôt » pour
  HTTP & redirections, Ports & sous-réseaux, Carte OSINT, badge « N surveillances actives »), contenu à droite.
- Pages : `Home` (moniteurs en cours sous forme de cartes, catalogue, journal des dernières exécutions en
  mémoire), `DnsPropagation` (formulaire, 4 compteurs, tableau des résolveurs, courbe de convergence SVG),
  `Ping` (formulaire, 5 compteurs, graphe de latence SVG des 120 derniers paquets, bandeau « ICMP indisponible,
  passer en TCP » le cas échéant), `Settings` (version, bouton « Vérifier les mises à jour », bandeau de mise à jour
  avec notes et bouton « Installer et relancer », dépôt GitHub, jeton, notifications avec bouton de test, intervalles).
- Pages v0.2.0, même grammaire visuelle que les pages existantes (formulaire en tête, compteurs, panneaux) :
  `DnsInspector` (domaine + résolveur au choix, bouton « Inspecter » ; un panneau par type avec enregistrements
  en police mono, TTL et PTR en regard des adresses ; indicateur DNSSEC ; bouton « Copier au format zone » qui
  produit `name ttl IN TYPE value` par ligne), `Whois` (champ unique domaine / IP / ASN ; fiche synthétique
  selon `kind` avec dates et jours avant expiration, statuts, serveurs de noms ou plage et ASN ; dépliant
  « Réponse brute » mono), `TlsCert` (hôte, port, SNI optionnel ; bandeau de verdict vert / orange < 30 jours /
  rouge invalide ou expiré ; compteurs protocole, chiffrement, ALPN, jours restants ; chaîne sous forme de
  cartes feuille → racine avec SAN dépliables). Pendant la requête, bouton désactivé et squelette.
  `PageName` ajoute `dnsinspect`, `whois`, `tls`. Les rapports de la session sont gardés dans `state.svelte.ts`
  (dernier rapport par outil et historique des 20 dernières requêtes, cliquable pour réafficher) ; chaque
  requête terminée ajoute une entrée au journal de `Home`. La copie passe par `runtime.ClipboardSetText`
  sous Wails, `navigator.clipboard` sinon.
- `frontend/src/lib/api.ts` encapsule les bindings `../wailsjs/go/main/App` et `../wailsjs/runtime`. Quand
  `window.go` est absent (page ouverte dans un navigateur via `npm run dev`), il bascule sur un mock qui simule
  une propagation et un ping, et renvoie des rapports plausibles pour l'inspecteur DNS, le whois et le TLS,
  pour pouvoir développer et vérifier l'UI sans Wails.
- Un toast en bas à droite affiche chaque événement `notification`.
