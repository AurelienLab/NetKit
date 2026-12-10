# NetKit

Boîte à outils réseau et OSINT personnelle, en application de bureau pour macOS et Windows.
Elle regroupe des outils du quotidien : propagation DNS multi-résolveurs, ping ICMP ou TCP, inspecteur DNS,
whois / RDAP (domaine, IP, ASN), certificat TLS, chaîne de redirections HTTP avec en-têtes de sécurité, calcul de
sous-réseaux, test de ports TCP, et une carte OSINT qui part d'un domaine, d'une IP ou d'un ASN (sous-domaines,
domaines hébergés, IP, ASN, préfixes annoncés) construite à partir de sources passives et gratuites : journaux de
transparence des certificats (crt.sh), AlienVault OTX, HackerTarget, Shodan InternetDB, RIPEstat, DNS et Team Cymru.
La carte ne contacte jamais les hôtes découverts, et elle s'étend de proche en proche : « Cartographier depuis ce
nœud » ajoute à la carte affichée ce que l'on trouve depuis un hôte, une IP ou un ASN déjà découvert. Une clé API OTX gratuite, facultative, se saisit dans les réglages
pour débloquer le DNS passif ; HackerTarget limite ses requêtes gratuites à quelques dizaines par jour.

Les outils actifs (HTTP, test de ports) n'ouvrent des connexions vers une cible que sur votre action, en TCP connect,
sans paquet brut ni donnée envoyée. Ne testez que des hôtes que vous administrez ou êtes autorisé à sonder.
Construite avec Wails v2 : backend Go, interface Svelte 5 / TypeScript.
Aucun agent en arrière-plan ni démarrage au login : une surveillance ne vit que tant que la fenêtre est ouverte.
Outil personnel, distribué via les GitHub Releases de ce dépôt, sans signature Apple ni Microsoft.

## Installation

Les fichiers se trouvent dans la dernière [release](../../releases/latest).

### macOS

1. Télécharger `NetKit_<version>_macOS_arm64.dmg` (Apple Silicon) ou `NetKit_<version>_macOS_amd64.dmg` (Intel).
2. Ouvrir l'image disque et glisser `NetKit.app` dans `Applications`.
3. Premier lancement : l'application est signée ad hoc mais pas notarisée, Gatekeeper la bloque.
   - soit clic droit sur `NetKit.app` > **Ouvrir**, puis confirmer **Ouvrir** (sur les versions récentes de macOS :
     Réglages Système > Confidentialité et sécurité > **Ouvrir quand même**) ;
   - soit, dans un terminal :
     ```sh
     xattr -d com.apple.quarantine /Applications/NetKit.app
     ```

### Windows

1. Télécharger `NetKit_<version>_Windows_amd64_installer.exe` et le lancer.
2. SmartScreen affiche « Windows a protégé votre ordinateur » (exécutable non signé) :
   cliquer sur **Informations complémentaires** puis **Exécuter quand même**.
3. Microsoft Defender ou un autre antivirus peut classer `NetKit.exe` en menace (détection heuristique du type
   `Trojan:Win32/Wacatac…!ml`) : c'est un faux positif courant sur les binaires Go non signés, surtout ceux qui
   ouvrent des sockets ICMP. Vérifier d'abord l'empreinte de l'exécutable avec le fichier `SHA256SUMS.txt` de la
   release, puis soit ajouter une exclusion pour le dossier d'installation, soit signaler le faux positif à
   Microsoft (<https://www.microsoft.com/en-us/wdsi/filesubmission>), qui corrige en général sous quelques jours.
   La solution durable serait une signature Authenticode (par exemple via la SignPath Foundation pour les projets
   open source), non mise en place pour le moment.

## Mise à jour depuis l'application

1. Dans **Réglages**, renseigner le dépôt GitHub sous la forme `propriétaire/NetKit`.
2. Si le dépôt est privé, ajouter un jeton GitHub (fine-grained, accès en lecture au contenu du dépôt).
3. **Vérifier les mises à jour** : l'application télécharge l'archive de sa plateforme
   (`NetKit_darwin_arm64.zip`, `NetKit_darwin_amd64.zip` ou `NetKit_windows_amd64.zip`) et remplace son exécutable.
   Sur macOS, l'application est re-signée ad hoc après remplacement.

Une version compilée localement (version « dev ») ne propose jamais de mise à jour.

## Développement

Prérequis : Go (version du `go.mod`), Node 22, CLI Wails :

```sh
go install github.com/wailsapp/wails/v2/cmd/wails@v2.17.2
```

```sh
wails dev                       # application avec rechargement à chaud
go test ./...                   # tests Go
cd frontend && npm run check    # vérification Svelte / TypeScript
wails build                     # binaire de release dans build/bin
```

Après toute modification des méthodes de `App`, régénérer les bindings JS : `wails generate module`.

## Publier une version

```sh
git tag vX.Y.Z && git push --tags
```

Le workflow `.github/workflows/release.yml` construit macOS (arm64 et amd64) et Windows (amd64), puis publie une
GitHub Release avec des notes générées automatiquement. Les noms des archives `.zip` sont lus par l'updater intégré :
ne pas les changer sans modifier `internal/update`. Le workflow `ci.yml` lance `go vet`, `go test` et la vérification
du frontend à chaque push et pull request.

## Structure du projet

```
main.go, app.go        point d'entrée Wails et façade exposée au frontend
internal/              cœur, configuration, modules (dnsprop, ping, dnsinspect, whois, tlscert, httpcheck, ports, osint), mise à jour
frontend/              interface Svelte 5 + Vite + TypeScript
build/                 ressources de packaging (icône, Info.plist, installeur NSIS)
.github/workflows/     CI et release
```

Le détail (contrat d'API entre Go et le frontend, événements, types, règles métier) est dans
[docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).
