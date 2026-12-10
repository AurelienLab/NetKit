# NetKit

Boîte à outils réseau et OSINT personnelle : application de bureau Wails v2 (Go + Svelte 5 / TypeScript), macOS et Windows.
Lire `docs/ARCHITECTURE.md` avant de toucher au code : il fixe le contrat entre le backend Go et le frontend.

## Règles
- Pas d'agent en arrière-plan, pas de démarrage au login : une surveillance vit tant que la fenêtre est ouverte.
- Tout nouvel outil est un module Go sous `internal/modules/<nom>` exposé via `app.go`, et une page Svelte sous `frontend/src/pages`.
- Les textes de l'interface sont en français. Le code, les identifiants et les commentaires en anglais.
- Pas de dépendance JS au-delà de Svelte et Vite sauf nécessité réelle. Icônes en SVG inline, jamais d'emoji.
- Sources OSINT : passives et gratuites par défaut. Rien d'actif vers une cible sans option explicite.

## Commandes
- `wails dev` : dev avec rechargement. `wails build` : binaire de release dans `build/bin`.
- `go test ./...` côté Go, `npm run check` dans `frontend/` côté Svelte.
- Bindings JS régénérés par `wails generate module` après tout changement des méthodes de `App`.
