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
internal/modules/httpcheck   HTTP : chaîne de redirections, en-têtes, en-têtes de sécurité (v0.3.0, actif)
internal/modules/ports       calcul CIDR (hors ligne) et test de ports TCP connect (v0.3.0, actif)
internal/modules/osint       carte OSINT d'un domaine : sous-domaines, IP, ASN par sources passives (v0.4.0)
internal/update              vérification et application des mises à jour (GitHub Releases, go-selfupdate)
frontend/                    Svelte 5 + Vite + TS ; pages Home, DnsPropagation, Ping, DnsInspector, Whois, TlsCert, HttpCheck, Ports, OsintMap, Settings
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

```go
// Outils actifs v0.3.0 : ils ouvrent des connexions vers la cible, uniquement sur action explicite de l'utilisateur
HTTPInspect(rawURL string, opts httpcheck.Options) (httpcheck.Report, error)   // délai global 30 s
CIDRInfo(input string) (ports.Info, error)                                    // calcul pur, aucun réseau
CIDRSplit(cidr string, newPrefix int) ([]string, error)                       // au plus 1024 sous-réseaux
PortScan(scanID, host, portSpec string, timeoutMs int) (ports.ScanReport, error) // bloque jusqu'à la fin ou l'annulation
PortScanCancel(scanID string)

// Carte OSINT v0.4.0 (passif : registres, journaux de certificats et bases publiques ; jamais la cible elle-même)
OSINTMap(runID, target string, opts osint.Options) (osint.Graph, error)   // target = domaine, IP ou « AS<n> » (v0.5.0) ; 240 s max
OSINTCancel(runID string)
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
| `ports:progress`    | `{ scanId: string, done: number, total: number, result: PortResult }` | à chaque port testé pendant un `PortScan` |
| `osint:progress`    | `{ runId: string, stage: string, done: number, total: number, message: string }` | à chaque étape et chaque lot d'une collecte OSINT |

## Types (JSON tel que vu par le frontend ; tags `json` en camelCase)

```ts
// core
type MonitorInfo = { id: string; kind: "dnsprop" | "ping"; label: string;
  status: "running" | "converged" | "stopped" | "error"; detail: string; startedAt: string; updatedAt: string }

// config
type Config = { githubRepo: string; githubToken: string; checkUpdatesOnStartup: boolean;
  notifications: boolean; dnsIntervalSec: number; pingIntervalMs: number; otxApiKey: string }  // otxApiKey v0.5.0, optionnelle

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

// httpcheck
type HTTPOptions = { method: "GET" | "HEAD"; followRedirects: boolean; maxRedirects: number; browserUA: boolean;
  insecureTLS: boolean }
type HTTPHop = { url: string; ip: string; status: number; statusText: string; protocol: string; tls: boolean;
  location: string; redirect: boolean; rttMs: number; headers: Record<string, string>; server: string;
  contentType: string; contentLength: number; title: string }
type SecurityHeaders = { hsts: string; csp: string; xFrameOptions: string; xContentTypeOptions: string;
  referrerPolicy: string; permissionsPolicy: string; score: number }   // score = nombre d'en-têtes présents, 0 à 6
type HTTPReport = { at: string; url: string; finalUrl: string; hops: HTTPHop[]; totalMs: number;
  redirectLoop: boolean; tooManyRedirects: boolean; security: SecurityHeaders; error: string }

// ports
type CIDRInfo = { input: string; cidr: string; version: 4 | 6; prefix: number; address: string; network: string;
  broadcast: string; firstHost: string; lastHost: string; hosts: string; netmask: string; wildcard: string;
  netmaskBinary: string; class: string; scope: string }  // hosts en chaîne (IPv6 dépasse Number) ; scope : "public" | "privé" | "bouclage" | "lien local" | "multicast" | "réservé" | "partagé" | "documentation"
type PortResult = { port: number; state: "open" | "closed" | "filtered"; service: string; rttMs: number }
type ScanReport = { scanId: string; at: string; host: string; ip: string; spec: string; total: number; done: number;
  open: number; closed: number; filtered: number; results: PortResult[]; durationMs: number; cancelled: boolean }

// osint
type OSINTOptions = { sources: string[]; depth: number; resolve: boolean; maxHosts: number }
  // sources parmi "crtsh" | "otx" | "hackertarget" | "internetdb" | "ripestat" ; depth 1 ou 2 ; maxHosts 50..500 (0 → 200)
type OSINTNode = { id: string; kind: "domain" | "subdomain" | "ip" | "asn" | "ns" | "mx" | "prefix"; label: string;
  flagged: boolean; sources: string[]; data: Record<string, string> }
type OSINTEdge = { from: string; to: string;
  kind: "sub" | "a" | "aaaa" | "cname" | "ns" | "mx" | "asn" | "hosts" | "announces" }
type OSINTSource = { name: string; status: "ok" | "error" | "skipped"; count: number; ms: number; error: string }
type OSINTGraph = { runId: string; at: string; target: string; kind: "domain" | "ip" | "asn"; domain: string;
  nodes: OSINTNode[]; edges: OSINTEdge[]; sources: OSINTSource[]; durationMs: number; cancelled: boolean;
  truncated: boolean; limits: string[] }   // domain = target quand kind = "domain", sinon vide ; limits : plafonds atteints, en français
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

HTTP & redirections (`httpcheck`, actif : une requête HTTP par saut vers la cible, sur action explicite)
- `rawURL` sans schéma → `https://` ajouté. Méthode `GET` par défaut (`HEAD` sur option ; certains serveurs répondent
  405, le rapport le montre). Le corps est lu jusqu'à 64 Ko puis abandonné ; si `Content-Type` est HTML, `title` =
  contenu de `<title>` (espaces normalisés, 200 caractères max).
- Redirections suivies manuellement (client `CheckRedirect` qui refuse) pour capturer chaque saut : `location`
  résolu contre l'URL du saut. `followRedirects: false` → un seul saut. `maxRedirects` 1..20, 10 par défaut ;
  dépassement → `tooManyRedirects: true`. Une URL déjà vue dans la chaîne → `redirectLoop: true`, arrêt.
  `redirect` = statut 3xx avec `Location`.
- `headers` : en-têtes de réponse du saut, clés en minuscules, valeurs multiples jointes par `, `. `protocol` =
  `HTTP/1.1` ou `HTTP/2.0`. `tls` = schéma https. `ip` = adresse jointe (via `httptrace`). `rttMs` = de l'envoi à la
  fin des en-têtes.
- `User-Agent` : `NetKit/<version>` par défaut ; `browserUA: true` envoie un UA de navigateur générique (Chrome
  récent) et `Accept` / `Accept-Language` correspondants, pour voir ce qu'un navigateur verrait. `insecureTLS` ignore la
  vérification du certificat (le rapport reste honnête : aucun masquage ailleurs). Pas de cookies conservés entre les
  sauts, pas de cache, pas de proxy système autre que celui de l'environnement. Délai 10 s par saut, 30 s au total.
- `security` : lu sur la réponse finale (dernier saut), valeurs brutes (vide si absent) de `Strict-Transport-Security`,
  `Content-Security-Policy` (ou `-Report-Only`, marqué « (report-only) » en suffixe), `X-Frame-Options`,
  `X-Content-Type-Options`, `Referrer-Policy`, `Permissions-Policy` ; `score` = nombre d'en-têtes présents.
- `error` dans le rapport quand un saut échoue (DNS, connexion, délai) ; les sauts réussis restent listés. Retour
  `error` Go seulement pour une URL invalide. Tests unitaires avec `httptest` : chaîne de 3 redirections, boucle, dépassement,
  HEAD 405, en-têtes de sécurité, titre HTML, échec de connexion.

Ports & sous-réseaux (`ports`)
- `CIDRInfo` (hors ligne) : accepte `10.0.0.0/8`, `192.168.1.10/24`, `192.168.1.10 255.255.255.0`, une IP seule (/32
  ou /128), IPv6 `2001:db8::/32`. `network` et `broadcast` de l'IPv4 ; en IPv6, `broadcast` vide, `firstHost` =
  réseau, `lastHost` = dernière adresse. IPv4 /31 et /32 : `firstHost`/`lastHost` = bornes, `hosts` = 2 et 1.
  `hosts` = adresses utilisables en chaîne décimale (IPv4 : taille − 2 sauf /31 /32). `class` A..E pour IPv4 (vide en v6).
  `scope` selon les plages RFC 1918 / 4193 / 1122 / 3927 / 4291 / 5771 / 6598 (CGNAT → « partagé »).
- `CIDRSplit(cidr, newPrefix)` : sous-réseaux de taille `newPrefix` dans `cidr`, `newPrefix` > préfixe et au plus 1024 résultats, sinon erreur.
- `PortScan` (actif : TCP connect uniquement, jamais de SYN brut, aucune donnée envoyée après connexion, pas de bannière) :
  `portSpec` = liste `22,80,443,8000-8100` ou mot-clé `courants` (21, 22, 23, 25, 53, 80, 110, 143, 443, 465, 587, 993, 995,
  1433, 3306, 3389, 5432, 5900, 6379, 8080, 8443, 27017) ; au plus 1024 ports par scan, sinon erreur. `host` résolu une
  fois (`ip` dans le rapport, première adresse). Concurrence 64, `timeoutMs` 200..5000 (défaut 1500).
  `state` : `open` si connexion établie (fermée aussitôt), `closed` sur refus (RST), `filtered` sur délai ou autre erreur.
  `service` : nom IANA usuel depuis une table statique d'une centaine d'entrées, vide sinon.
- Un événement `ports:progress` par port testé, dans l'ordre d'achèvement ; `results` du rapport final triés par port.
  `PortScanCancel` arrête les connexions en attente ; le rapport revient avec `cancelled: true` et ce qui a été testé.
  Les scans en cours sont annulés à la fermeture de la fenêtre. Un `scanID` déjà actif → erreur.
- Tests unitaires : parsing du `portSpec` (bornes, doublons, limite), `CIDRInfo` v4/v6 avec cas /31, /32, /128, classes et
  portées, `CIDRSplit`, scan sur 127.0.0.1 avec un listener ouvert, un port fermé et annulation.

Carte OSINT (`osint`, passif : aucune connexion vers les hôtes découverts ; seules des bases publiques sont lues)
- Entrée : un domaine (apex ou sous-domaine ; la collecte porte sur le domaine saisi et ses sous-domaines).
  `data` des nœuds est une map texte libre, clés documentées ci-dessous, pour rester extensible sans casser le contrat.
- Étapes, émises via `osint:progress` (`stage` parmi `sources`, `resolve`, `enrich`, `pivot`, `done`, `message` en français
  ex. « crt.sh : 143 noms ») :
  1. **sources** en parallèle (délai 20 s chacune sauf crt.sh : 90 s, `User-Agent: NetKit/<version>`, aucune clé API) :
     - `crtsh` : `https://crt.sh/?q=%25.<domaine>&output=json`, champ `name_value` découpé par ligne, `*.` retiré,
       minuscules, doublons fusionnés ; `data.firstSeen` = plus ancien `not_before`. crt.sh est lent (30 à 90 s sur un
       domaine riche) et répond 502/503 sous charge : délai 90 s et une relance après 2 s sur erreur 5xx ; le message
       de l'étape l'annonce. Les appels crt.sh du pivot en profondeur 2 ont le même délai de 90 s (v0.5.2).
     - `otx` : `https://otx.alienvault.com/api/v1/indicators/domain/<domaine>/passive_dns` (`passive_dns[].hostname`,
       `address`, `record_type`, `first`) et `/general` pour `pulse_info.count` → `data.pulses` ; `flagged` si > 0.
     - `hackertarget` : `https://api.hackertarget.com/hostsearch/?q=<domaine>` (lignes `hôte,ip`) ; une réponse commençant
       par `error` ou `API count exceeded` → source en `error` avec ce message.
     - `internetdb` : pas de découverte ; utilisé à l'étape enrich.
     Une source absente de `opts.sources` est `skipped`. Un échec de source n'arrête jamais la collecte.
  2. **resolve** (si `opts.resolve`, défaut vrai) : A, AAAA et CNAME de chaque hôte via 1.1.1.1 (UDP, délai 3 s, repli TCP),
     concurrence 16 ; NS et MX du domaine saisi deviennent des nœuds `ns` / `mx` reliés par `ns` / `mx` et résolus
     aussi. Un hôte sans réponse reste un nœud `subdomain` sans arête `a`. `data.cname`, `data.ips` (liste « , »).
     Les hôtes au-delà de `maxHosts` ne sont pas résolus et `truncated: true` (ordre : apex, puis alphabétique).
  3. **enrich** des IP (concurrence 8) : PTR via 1.1.1.1 → `data.ptr` ; ASN via Team Cymru (`whois.OriginASN`, à exporter
     depuis `internal/modules/whois/cymru.go`) → nœud `asn` (`id` « AS13335 », `data.name`, `data.country`, `data.rir`),
     arête `asn`, `data.asn`/`data.asnName`/`data.prefix` sur l'IP ; si `internetdb` est activé :
     `https://internetdb.shodan.io/<ip>` → `data.ports` (« 22, 80, 443 »), `data.hostnames`, `data.vulns` (nombre),
     `data.tags` ; 404 = rien, pas d'erreur. Si `otx` est activé : `/api/v1/indicators/IPv4/<ip>/general` sur au plus
     20 IP → `data.pulses`, `flagged` si > 0. Limite : 100 IP enrichies, le reste reste nu.
  4. **pivot** (si `depth` = 2 et `hackertarget` activé) : `https://api.hackertarget.com/reverseiplookup/?q=<ip>` sur au
     plus 10 IP (les plus partagées d'abord, c'est-à-dire reliées au plus d'hôtes) ; les domaines trouvés hors du domaine
     saisi deviennent des nœuds `domain` reliés à l'IP par `hosts` (50 par IP max, `data.pivot: "reverse-ip"`), non résolus.
- Identifiants : nœud hôte = nom en minuscules sans point final ; IP = adresse texte ; ASN = « AS<n> ». `sources` d'un
  nœud = noms des sources qui l'ont cité (`dns` pour ce qui vient de la résolution). Les arêtes sont dédoublonnées.
  Le domaine saisi est l'unique nœud `domain` de niveau 0 ; chaque sous-domaine est relié à lui par `sub` (directement,
  sans hiérarchie intermédiaire). `flagged` sur un hôte ou une IP selon OTX ; jamais inventé.
- Délai global 240 s (pour laisser au pivot ses dix recherches crt.sh à 90 s, quatre à la fois) ; `OSINTCancel` rend le graphe partiel avec `cancelled: true`. Un `runID` déjà actif → erreur.
  Tests unitaires avec `httptest` pour chaque parseur (crt.sh, OTX, HackerTarget, InternetDB) et un serveur DNS local
  pour la résolution ; aucun test ne touche le réseau.

Carte OSINT depuis une IP ou un ASN (v0.5.0)
- `target` est détecté comme le whois : IP v4/v6 → `kind: "ip"`, `AS<n>` ou entier → `asn`, sinon domaine. Le nœud racine
  porte le `kind` correspondant (`ip` ou `asn`). `limits` liste en français chaque plafond atteint, ex. « HackerTarget :
  50 domaines sur cette IP, liste tronquée », « 100 IP enrichies sur 143 » ; `truncated` = `limits` non vide.
- Clé OTX : `Config.otxApiKey` (vide par défaut). Transmise en en-tête `X-OTX-API-KEY` quand elle existe ; sans clé, les
  appels OTX sont tentés tels quels et un 403 est rapporté en erreur de source « OTX : clé API requise (Réglages) ».
- Depuis une **IP** : étapes `enrich` (PTR, ASN Cymru, InternetDB, OTX IPv4 `general`) puis `sources` : HackerTarget
  `reverseiplookup`, InternetDB `hostnames`, OTX IPv4 `passive_dns` (hostnames) → nœuds `domain` reliés par `hosts`
  (chaque source attribuée), au plus `maxHosts` domaines (ordre : sources dans cet ordre, puis alphabétique), puis
  `resolve` de ces domaines (A, AAAA seulement) → autres IP (au plus 100, enrichies ASN seulement, sans InternetDB ni OTX
  sauf si ≤ 20), puis `pivot` si `depth` = 2 : sous-domaines crt.sh des 10 premiers domaines trouvés (nœuds `subdomain`,
  arête `sub`, non résolus).
- Depuis un **ASN** : `enrich` (nom et pays Cymru, `AS<n>.asn.cymru.com`) puis `sources` : RIPEstat
  `https://stat.ripe.net/data/announced-prefixes/data.json?resource=AS<n>` → nœuds `prefix` (`id` = préfixe CIDR,
  `data.family` « IPv4 » / « IPv6 », `data.firstSeen` = premier `timelines[].starttime`) reliés par `announces`, au plus 200
  (IPv4 d'abord, plus courts d'abord, `limits` sinon) ; `data.prefixes` sur le nœud ASN = total annoncé. `depth` = 2 n'ajoute
  rien pour un ASN (`limits` le dit : « profondeur 2 sans effet pour un ASN »).
- `ripestat` est aussi utilisé depuis une IP si activé : `network-info/data.json?resource=<ip>` → `data.prefix` et `data.asn`
  quand Cymru n'a rien donné. Source `ripestat` : `skipped` quand non activée ou sans objet pour un domaine.
- Tests : détection du `target`, parcours IP et ASN contre des serveurs `httptest` (fixtures RIPEstat, OTX passive_dns IPv4,
  HackerTarget reverse IP), plafonds et `limits`, en-tête OTX présent quand la clé est fournie.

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
  Inspecteur DNS / Whois & RDAP / Certificat TLS / HTTP & redirections / Ports & sous-réseaux / Carte OSINT / Réglages ;
  la section « Autres outils » disparaît quand elle est vide ; badge « N surveillances actives »), contenu à droite.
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
- Pages v0.3.0, même grammaire. Chaque page d'outil actif porte sous son titre une ligne d'avertissement discrète
  « Outil actif : des connexions sont ouvertes vers la cible à votre demande. » `HttpCheck` : URL, méthode GET/HEAD,
  interrupteurs « Suivre les redirections » (avec nombre max) / « Se présenter comme un navigateur » / « Ignorer les
  erreurs TLS », bouton « Analyser » ; frise des sauts (statut coloré 2xx vert, 3xx info, 4xx orange, 5xx rouge, flèche
  vers le suivant, URL, IP, protocole, temps), compteurs sauts / temps total / statut final / score sécurité sur 6 ;
  panneau « En-têtes de sécurité » avec présence et valeur ; tableau des en-têtes de la réponse finale (dépliable par
  saut) ; bouton « Copier en curl » (commande équivalente, `-I` pour HEAD, `-L` si suivi, `-A` si UA navigateur, `-k` si
  insecure). `Ports` : deux volets. « Sous-réseaux » : champ unique recalculé à la saisie (sans bouton), fiche
  `CIDRInfo` en mono, découpage optionnel (nouveau préfixe → liste, bouton « Copier »). « Test de ports » : hôte, champ
  ports avec raccourcis « Courants » et « 1-1024 », délai, bouton « Tester » qui devient « Annuler » pendant le scan
  (`scanId` généré côté frontend avec `crypto.randomUUID()`), barre de progression alimentée par `ports:progress`,
  compteurs ouverts / fermés / filtrés, tableau trié ouverts d'abord avec service et temps, filtre « ouverts seulement ».
  `PageName` ajoute `http`, `ports`. Historique de session et journal comme en v0.2.0 (`app.reports.http`,
  `app.reports.ports` pour les scans ; le calcul CIDR n'est pas journalisé).
- Page v0.4.0 `OsintMap`, d'après la maquette « Carte OSINT » : badge « Mode passif » dans l'en-tête ; formulaire
  (domaine, cases Sources crt.sh / OTX / HackerTarget / InternetDB toutes cochées par défaut, Profondeur « 1 pivot » /
  « 2 pivots », interrupteur « Résoudre en DNS », bouton « Cartographier » qui devient « Annuler ») ; pendant la collecte,
  ligne d'étape et barre alimentées par `osint:progress` ; puis bandeau « N nœuds · M relations · K sources ·
  collecte terminée en T s », chips d'état par source (ok vert avec compte, erreur rouge avec message au survol, ignorée
  grise), compteurs sous-domaines / IP / ASN / signalés. Deux vues par onglets : **Carte**, un SVG plein panneau avec
  une disposition par forces écrite en TypeScript (aucune dépendance ; répulsion, ressorts sur les arêtes, gravité
  vers le centre, 300 itérations puis animation `requestAnimationFrame` jusqu'au repos), zoom à la molette, déplacement
  par glisser du fond, glisser des nœuds, couleurs par `kind` (domaine accent, sous-domaine texte, IP info, ASN
  avertissement, NS/MX atténué, anneau rouge si `flagged`), étiquettes masquées au-delà de 150 nœuds sauf au survol,
  légende, clic sur un nœud → panneau latéral droit « Faits et sources » (type, label, `data` en fiche clé/valeur avec
  libellés français, chips des sources, arêtes voisines cliquables) avec boutons de pivot « Inspecter DNS », « Whois »,
  « Certificat TLS » qui préremplissent la page cible et y naviguent (`app.prefill`, consommé au montage de ces pages) ;
  **Liste**, tableau des hôtes (hôte, IP, CNAME, ASN, sources, signalé) avec filtre texte et tri par colonne. Exports
  par copie : « Rapport Markdown » (titre, résumé, tableau des hôtes, tableau des IP avec ASN et ports, sources),
  « GraphML » (nœuds avec `kind`/`label`/`flagged`, arêtes avec `kind`), « JSON ». Historique de session et journal
  comme les autres outils (`app.reports.osint`, résumé « 37 hôtes · 12 IP · 4 ASN · 2 signalés »).
  `PageName` ajoute `osint`.
- v0.5.0 : le champ s'appelle « Point de départ » et accepte domaine, IP ou ASN ; un badge sous le champ affiche le type
  détecté (« Domaine », « Adresse IP », « ASN ») en temps réel, avec la même détection que le whois. Case Sources
  « RIPEstat » ajoutée (cochée par défaut) ; les cases sans objet pour le type détecté sont grisées avec l'infobulle
  « sans objet pour ce point de départ » (crt.sh et RIPEstat pour un domaine ne sont pas grisées : crt.sh sert, RIPEstat
  est ignorée ; pour une IP : crt.sh grisée sauf en profondeur 2 ; pour un ASN : tout sauf RIPEstat grisé). Bandeau orange
  « Plafonds atteints » listant `limits` quand il y en a. Nœud `prefix` (couleur info, forme carrée) et arête `announces`
  dans la légende, les libellés, les exports. Panneau latéral : bouton « Cartographier depuis ce nœud » sur les nœuds
  domaine, IP et ASN, qui relance une collecte avec ce nœud comme point de départ. Réglages : champ « Clé API OTX
  (facultative) » avec lien vers otx.alienvault.com, enregistré dans `otxApiKey` ; une note explique qu'elle débloque
  le DNS passif. Résumé du journal préfixé du type : « IP 203.0.113.5 : 12 domaines · 8 IP · 3 ASN ».
- v0.6.0, extension d'une carte : « Cartographier depuis ce nœud » n'ouvre plus une nouvelle carte, il **étend la carte
  affichée**. Le frontend lance `OSINTMap` sur le nœud choisi avec les options du formulaire, puis fusionne le graphe reçu
  dans le rapport courant, sans appel backend supplémentaire :
  - nœuds fusionnés par `id` : le nœud existant garde son `kind` et son `label`, ses `sources` sont réunies, ses `data`
    complétées clé par clé (une clé déjà remplie n'est pas écrasée), `flagged` = ou logique ; les nœuds nouveaux sont ajoutés
    tels quels ; arêtes dédoublonnées sur (`from`, `to`, `kind`) ;
  - `sources` : une entrée par source et par cible, nommée « crt.sh (AS13335) » pour les extensions, l'original sans
    suffixe ; `limits` concaténées avec le préfixe « AS13335 : » ; `durationMs` cumulé ; `cancelled` si l'extension l'a été ;
  - le rapport garde son `target` d'origine et gagne `extensions: string[]` (cibles étendues, dans l'ordre) et `truncated`
    recalculé. L'entrée d'historique est mise à jour en place (même identifiant) et son libellé devient
    « another.fr +2 » ; le bandeau de résumé affiche « étendu depuis AS13335, 1.1.1.1 ».
  - Pendant l'extension, la barre de progression s'affiche sous le bandeau, la carte reste visible et interactive, le
    bouton du panneau devient « Annuler l'extension ». L'extension est fusionnée en une fois à la fin ; une annulation
    (`OSINTCancel`) renvoie le graphe partiel avec `cancelled: true`, fusionné lui aussi, et la carte d'origine reste intacte.
  - Le graphe de forces reçoit la mise à jour **incrémentale** : les nœuds déjà placés gardent leur position, chaque nœud
    nouveau apparaît à côté de son premier voisin déjà placé (rayon 40 px, angle aléatoire) ou au centre, puis le
    refroidissement reprend (alpha 0,6) sans recentrer la vue ; les nœuds nouveaux sont mis en évidence 2 s (halo accent).
  - Le bouton est proposé sur tout nœud sauf les préfixes (domaine, sous-domaine, NS, MX, IP, ASN), masqué sur le nœud
    qui est déjà le point de départ ou déjà une extension ; le journal reçoit
    « Extension depuis AS13335 : +30 nœuds · +29 relations » ; les exports portent le graphe fusionné et listent les
    points de départ dans l'en-tête du rapport Markdown.
- `frontend/src/lib/api.ts` encapsule les bindings `../wailsjs/go/main/App` et `../wailsjs/runtime`. Quand
  `window.go` est absent (page ouverte dans un navigateur via `npm run dev`), il bascule sur un mock qui simule
  une propagation et un ping, et renvoie des rapports plausibles pour l'inspecteur DNS, le whois, le TLS, l'analyse
  HTTP, le scan de ports et la collecte OSINT (avec progression simulée et un graphe d'une quarantaine de nœuds),
  pour pouvoir développer et vérifier l'UI sans Wails.
- Un toast en bas à droite affiche chaque événement `notification`.
