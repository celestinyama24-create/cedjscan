# CEDJSCAN

Analyseur statique de sécurité (SAST) pour les applications web **Python / Django / Flask** et les migrations **PostgreSQL / Supabase**.
Il lit le code et les migrations SQL sans les exécuter et signale les failles courantes, avec sévérité, ligne et correctif recommandé.

### Tableau de bord web

Le tableau de bord local est disponible en anglais par défaut, en français, en espagnol et en allemand. Utilisez le sélecteur EN / FR / ES / DE dans l'en-tête, ou ouvrez directement :

- `http://127.0.0.1:5000/?lang=en`
- `http://127.0.0.1:5000/?lang=fr`
- `http://127.0.0.1:5000/?lang=es`
- `http://127.0.0.1:5000/?lang=de`

Les pages de détail conservent la langue du rapport enregistré par défaut, mais le paramètre `?lang=en`, `?lang=fr`, `?lang=es` ou `?lang=de` permet de la remplacer. L'historique est paginé par 20 analyses par page ; la recherche par cible et le filtre de risque s'appliquent à tout l'historique et restent conservés lors du changement de page. Une visualisation présente aussi le nombre de constats des 10 dernières analyses, de la plus ancienne à la plus récente ; elle montre une évolution des volumes, pas un score de sécurité. Le tableau de bord reste en lecture seule et écoute uniquement sur `127.0.0.1`.

## Ce que CEDJSCAN détecte

| Règle | Sévérité | Faille |
|---|---|---|
| `SQLI-001/002` | Critique | Injection SQL (f-string, concaténation, variable dans une requête, wrappers usuels `query_db`/`execute_query`/`run_query`) |
| `SEC-001` | Critique | Secret codé en dur, jetons Telegram/Stripe/AWS/GitHub/JWT reconnus et valeurs à forte entropie dans un contexte sensible |
| `SEC-002` | Critique | Identifiants intégrés dans une URL de base de données |
| `CMD-001/002/003` | Critique / Haute | Injection de commandes (`os.system`, `subprocess` avec `shell=True`, `os.popen`, `asyncio.create_subprocess_shell`) |
| `XSS-001/002/003/010` | Haute / Moyenne | XSS/SSTI (`mark_safe`, `render_template_string` dynamique, réponses HTML contenant des données de requête, filtre `|safe`) |
| `DESER-001/002` | Haute | Désérialisation non sûre (YAML non sûr, `pickle`, `dill`, `cloudpickle`, `joblib`, `shelve`, `torch.load` sans `weights_only=True`, `numpy.load` avec `allow_pickle=True`) |
| `ARCHIVE-001` | Haute | Extraction TAR sans filtre `data` explicite ou avec `fully_trusted` (risque de traversée de chemins selon la version Python) |
| `TMP-001` | Moyenne | Utilisation de `tempfile.mktemp()` sans création atomique du fichier (risque de course) |
| `PATH-001` | Haute | Traversée de répertoires (chemin de fichier contrôlé directement ou via des variables locales par une requête web) |
| `SSRF-001` | Haute | Destination issue d'une requête transmise à `requests`/`requests.api`, `httpx`, `urllib.request`, `aiohttp`, `urllib3`, `http.client` ou `socket` (formes reconnues) |
| `XSS-010` | Moyenne | Désactivation de l'auto-échappement Jinja (`|safe`, `{% filter safe %}`, `{% autoescape false %}` et `Environment(autoescape=False)`) dans les templates et environnements Jinja2 `.html`, `.htm`, `.jinja`, `.jinja2` et `.j2` |
| `REDIR-001` | Moyenne | Redirection dont la destination provient d'une donnée de requête ; reconnaît les allowlists d'hôtes, `url_has_allowed_host_and_scheme`, `url_for`/`reverse` et les gardes exigeant un chemin relatif (schéma et autorité absents) |
| `XXE-001` | Haute | Activation explicite des entités externes SAX ou options dangereuses de `lxml.etree.XMLParser` |
| `IDOR-001` | Moyenne (expérimental) | Accès ou mutation ORM via un identifiant contrôlé, notamment `filter(...).delete()`, `filter_by(...).delete()`, `get_object_or_404` et `get_or_404`, sans filtre propriétaire ni contrôle de permission reconnu ; candidat à vérifier, pas preuve d'IDOR |
| `DATA-001` | Moyenne (expérimental) | Ligne complète issue de `SELECT *` renvoyée par une route HTTP ; vérifier l'exposition de champs privés et le schéma de réponse |
| `DB-001` | Haute (expérimental) | Table du schéma public sans RLS alors qu'un droit explicite anon/public est accordé |
| `DB-002` | Haute (expérimental) | Politique RLS permissive `USING (true)` ou `WITH CHECK (true)` applicable à anon/public |
| `DB-003` | Haute (expérimental) | Fonction PostgreSQL `SECURITY DEFINER` sans `SET search_path` dans sa définition ou via `ALTER FUNCTION` |
| `DB-004` | Haute (expérimental) | Privilèges d'écriture larges accordés à anon/public lorsque RLS est absent ou qu'une politique publique est ouverte |
| `DB-005` | Moyenne (expérimental) | Fonction `SECURITY DEFINER` du schéma public explicitement exécutable par anon/public |
| `ANDROID-001` | Moyenne (expérimental) | Sauvegarde Android activée ou laissée à la valeur par défaut dans `AndroidManifest.xml` |
| `ANDROID-002` | Haute (expérimental) | Composant Android exporté sans permission de protection |
| `ANDROID-003` | Haute (expérimental) | Trafic HTTP autorisé dans le manifeste ou URL HTTP codée en dur dans Dart |
| `ANDROID-004` | Moyenne (expérimental) | Deep link avec schéma personnalisé sans hôte restrictif dans une activité exportée |
| `ANDROID-005` | Haute (expérimental) | Valeur sensible enregistrée dans `SharedPreferences` |
| `CSRF-001` | Moyenne | Vue Django décorée avec `csrf_exempt` (à vérifier selon les protections alternatives) |
| `COOKIE-001` | Moyenne | Cookie de session/authentification créé notamment par `HttpResponse`/`JsonResponse.set_cookie()` Django sans attributs `Secure` et/ou `HttpOnly` explicites ; prend en compte les options transmises par `**dict` et ignore `delete_cookie` |
| `COOKIE-002` | Moyenne | Cookie sensible avec `SameSite=None` sans `Secure` |
| `COOKIE-003/004` | Moyenne | Cookies Django de session/CSRF explicitement configurés sans `Secure` ou sans `HttpOnly` |
| `UPLOAD-001` | Haute | Enregistrement d'un téléversement avec un nom fourni par l'utilisateur sans assainissement détecté |
| `UPLOAD-002` | Moyenne | Utilisation du type MIME déclaré par le client dans une décision de validation (à confirmer par une vérification indépendante du contenu) |
| `UPLOAD-003` | Info | Absence de limite Flask `MAX_CONTENT_LENGTH` repérée dans le code analysé malgré un téléversement |
| `TLS-001` | Haute | Vérification TLS désactivée (`verify=False`) |
| `TLS-002` | Haute | Création d'un contexte SSL avec `ssl._create_unverified_context()` sans validation des certificats |
| `TLS-003` | Haute | Utilisation explicite de protocoles SSL/TLS obsolètes (`SSLv2`, `SSLv3`, TLS 1.0 ou TLS 1.1) |
| `CRYPTO-001` | Moyenne | Utilisation de MD5 ou SHA-1 via `hashlib` sans `usedforsecurity=False` explicite |
| `CRYPTO-002` | Haute | Générateur pseudo-aléatoire `random` utilisé pour créer un jeton, nonce ou identifiant lié à la sécurité |
| `JWT-001` | Critique | Décodage JWT avec vérification de signature désactivée |
| `JWT-002` | Haute | Utilisation de l'algorithme JWT non signé `none` |
| `CFG-001` | Moyenne | Paramètre `DEBUG=True` ou mode debug explicitement activé (à confirmer selon la configuration de production) |
| `CFG-002` | Moyenne | Paramètres Django de transport et d'hôtes affaiblis (`ALLOWED_HOSTS=['*']`, HSTS nul, redirection HTTPS ou nosniff désactivés) |
| `CFG-003` | Moyenne | Politiques Django de référent et d'isolation inter-origines explicitement affaiblies |
| `EVAL-001/002` | Haute | `eval()` / `exec()` |
| `DEP-001` | Haute | Dépendance PyPI avec vulnérabilité connue (base OSV) |

Le diagnostic `PARSE-001` est informatif : il signale un fichier Python, SQL, template ou configuration illisible, mal formé ou impossible à analyser (syntaxe, encodage ou limites de ressources). Il ne représente pas une vulnérabilité confirmée, mais indique qu'une partie du code n'a pas été couverte. Le scan continue sur les autres fichiers.

## Détection des secrets

La règle `SEC-001` combine les noms de variables sensibles déjà reconnus avec des signatures de jetons Telegram, Stripe, GitHub et JWT, ainsi qu'une mesure d'entropie de Shannon pour les longues valeurs affectées à des noms de secrets. Les valeurs détectées ne sont jamais recopiées dans le message ou le correctif du constat. L'option `--git-history` analyse aussi les lignes ajoutées dans les 500 derniers commits accessibles par les références locales ; elle est bornée à 30 secondes et 8 Mio de diff.

Les exemples, placeholders, variables d'environnement, URL et chaînes trop courtes ou de faible entropie sont exclus. Le corpus de validation utilise des chaînes synthétiques ressemblant à des jetons ; il ne contient aucune clé réelle et ne permet pas de conclure à la précision sur des secrets de production. Sur le corpus étiqueté de la phase 3.3, les 40 cas positifs sont détectés et les 40 cas négatifs ignorés (100 % de précision et de rappel sur ce corpus synthétique uniquement ; aucune garantie sur des secrets de production). Les détections par signature et entropie restent des indices statiques à vérifier et à révoquer en cas d'exposition. Pour inclure l'historique local : `cedjscan ./mon-depot --git-history`. Cette option ne contacte aucun serveur distant et n'analyse que les références Git présentes localement.

## Flux de données dans les constats

Chaque constat inclut un chemin structuré **source → étapes → puits**. La sortie texte affiche ce chemin, le rapport JSON le conserve dans `dataflow` (schéma 1.4), et SARIF 2.1.0 l'expose dans `codeFlows/threadFlows`.

Exemple simplifié pour une destination HTTP contrôlée par la requête :

```text
source : request.args.get('url')       app.py:10
étape  : url = request.args.get('url') app.py:10
puits  : requests.get(url)             app.py:11
```

Les étapes contiennent le type (`source`, `step`, `sink`), le libellé, le fichier et la ligne. Pour les règles de configuration sans flux utilisateur, le rapport relie la déclaration de configuration au constat. Les propagations par fonctions locales peuvent être résumées ; ce chemin explique l'analyse statique et ne constitue pas une preuve d'exploitabilité. Les schémas JSON 1.2 et 1.3 restent disponibles pour lire les anciens rapports.

## Niveau de confiance

La confiance décrit la solidité de l'indice statique ; elle est distincte de la sévérité (impact potentiel).

- **high** : preuve statique directe ou configuration explicitement dangereuse.
- **medium** : motif crédible, mais une partie du contexte d'exécution reste à confirmer.
- **low** : heuristique, information contextuelle ou règle expérimentale.

Les règles expérimentales `IDOR-001`, `DATA-001`, `DB-001` à `DB-005` et `ANDROID-001` à `ANDROID-005` sont plafonnées à `low`, même si un appelant demande explicitement `high`. Par défaut, `low` affiche tous les constats.

Filtrer les constats moins certains :

```bash
cedjscan ./mon-projet --min-confidence high
```

Les niveaux de confiance figurent dans la sortie texte, le JSON (schéma 1.4), SARIF, le rapport PDF et le tableau de bord local.

## Ignorances ciblées et configuration du projet

Une alerte peut être ignorée avec une raison obligatoire. Un commentaire seul sur la ligne précédente cible la prochaine ligne de code ; un commentaire en fin de ligne cible cette même ligne.

```python
# cedjscan: ignore[SQLI-001] Faux positif confirmé : la valeur est constante ici.
run_query()
```

Chaque directive retire **une seule** alerte correspondant à la règle et à la ligne ciblée. Une raison absente, un identifiant inconnu ou une directive devenue sans cible est refusé.

CEDJSCAN charge automatiquement `cedjscan.toml` à la racine du projet ; utiliser `--config chemin/cedjscan.toml` pour en choisir un autre.

```toml
[scan]
exclude_dirs = ["generated", "vendor"]
include_tests = false

[rules]
"IDOR-001" = true
"SQLI-001" = true
"SSRF-001" = false

[thresholds]
min_confidence = "medium"
fail_on = "haute"
```

Les dossiers `tests`, `test`, `fixtures`, environnements virtuels, caches, `.git`, `build` et `dist` sont exclus par défaut. `exclude_dirs` ajoute des exclusions ; `include_tests = true` réintègre les dossiers de tests. Une règle définie à `false` est désactivée. Les seuils du fichier sont remplacés par les options CLI explicites.

```bash
cedjscan ./mon-projet --config cedjscan.toml
```

## Corrections automatiques prudentes

`--fix` prépare un **aperçu diff uniquement** ; aucun fichier n'est modifié. Les corrections proposées sont limitées aux cas que CEDJSCAN peut vérifier :

- `yaml.load` / `yaml.unsafe_load` : bascule vers `yaml.safe_load` (ou `safe_load_all`) ; un `Loader` explicitement non sûr est remplacé par `SafeLoader`.
- `verify=False` : devient `verify=True`.
- Cookies sensibles : ajout ou activation de `secure=True` et `httponly=True`, uniquement si les options ne sont pas dynamiques.
- SQL SQLite : une f-string simple dans `cursor.execute` est convertie en paramètre `?` lorsque la connexion SQLite et la comparaison d'égalité sont reconnues sans ambiguïté.

```bash
# Aperçu : aucun fichier modifié
cedjscan ./mon-projet --fix

# Application explicite, puis nouvelle analyse automatique
cedjscan ./mon-projet --fix --apply
```

Les corrections SQL ne sont pas proposées si le pilote ou le dialecte n'est pas identifié, si la f-string contient plusieurs expressions ou si l'interpolation n'est pas une valeur d'égalité simple. Les concaténations SQL complexes, les options de cookie dynamiques et les autres cas restent à corriger manuellement. Vérifiez toujours le diff et testez votre application avant de déployer.

## Compatibilité et distribution

La version courante prend en charge Python **3.10 à 3.14**. Python 3.9 n'est plus inclus dans la matrice de prise en charge. Les distributions source et wheel sont construites et validées dans la CI sur chaque version annoncée. Le paquet conserve sa licence propriétaire, déclarée avec l'identifiant SPDX `LicenseRef-Proprietary` et le fichier `LICENSE`.

## Installation

Pour installer une version distribuée (wheel), suivez le guide complet : [`docs/installation.md`](docs/installation.md). Il couvre Windows, macOS, Linux, les options complémentaires, la vérification et la désinstallation.

Pour contribuer depuis une copie du dépôt, l'installation éditable reste disponible :

```bash
python -m pip install -e ".[pdf,web,test]"
```

Les commandes `pip install -e .` ci-dessus sont destinées au développement depuis les sources, pas à la remise d'un paquet à un utilisateur final.

## Langue de l'interface et des rapports

CEDJSCAN prend en charge l'anglais (`en`), français (`fr`), espagnol (`es`) et allemand (`de`). L'anglais est la langue par défaut. Choisissez la langue pour une analyse :

```bash
cedjscan ./mon-projet --language en
cedjscan ./mon-projet --language fr
cedjscan ./mon-projet --language es
cedjscan ./mon-projet --language de
```

L'option courte `--lang` est également disponible. La variable d'environnement `CEDJSCAN_LANG` définit la langue par défaut ; l'ancien nom `SECU_SCAN_LANG` reste accepté comme alias. Les codes de langue régionaux comme `fr_FR`, `fr-CA`, `es_ES` et `de-DE` sont normalisés.

Les identifiants de règles (par exemple `SQLI-001`) et les valeurs de gravité du JSON restent stables pour préserver l'intégration avec les outils existants. Les descriptions et correctifs destinés aux personnes, ainsi que les libellés des rapports PDF, suivent la langue choisie. Les descriptions d'avis provenant de bases externes de vulnérabilités peuvent rester dans leur langue d'origine.
### Historique des analyses en anglais, français, espagnol ou allemand

Les commandes d'historique respectent aussi `--language` / `--lang` :

```bash
cedjscan --history --language en
cedjscan --history --language fr
cedjscan --history --language es
cedjscan --history --language de
```

Les messages de sauvegarde et les erreurs de consultation de l'historique suivent la même langue.

## Cache local des analyses

Le cache est activé automatiquement pour les analyses de répertoires. Le moteur répartit aussi les fichiers indépendants sur un maximum de quatre processus et fusionne les constats par chemin trié pour conserver un ordre déterministe. Utilisez `--workers 1` pour le mode séquentiel ou `--workers 4` pour forcer quatre workers. Il conserve les résultats par empreinte SHA-256 de fichier et version du moteur ; pour le code Python, l'empreinte inclut aussi les résumés des modules importés afin d'invalider les analyses dépendantes lorsqu'un résumé change. Les migrations SQL sont mises en cache comme un groupe, car leur ordre et leurs déclarations peuvent interagir.

Emplacement par défaut : `~/.cache/cedjscan/scans` sous Linux/macOS ou `%LOCALAPPDATA%\CEDJSCAN\cache\scans` sous Windows. La variable `CEDJSCAN_SCAN_CACHE_DIR` permet de choisir un autre dossier. Le cache est une optimisation : une entrée corrompue est recalculée et une erreur d'écriture ne bloque pas l'analyse. L'API Python `scan_directory(..., use_cache=False)` permet de désactiver le cache pour un contrôle ponctuel.

## Détection des générateurs aléatoires non sûrs

La règle `CRYPTO-002` signale l'affectation de valeurs issues du module Python `random`
à des variables dont le nom indique un usage sensible (jeton, secret, mot de passe,
clé d'API, identifiant de session, nonce ou valeur CSRF). Le module `random` n'est
pas conçu pour générer des secrets imprévisibles. Utilisez le module `secrets`
(`token_urlsafe`, `token_bytes`, `randbelow`) ou `os.urandom()`.
Les usages ordinaires de `random` ne sont pas signalés.

La règle `CFG-003` signale `SECURE_REFERRER_POLICY="unsafe-url"`, qui peut divulguer l'URL complète lors d'une navigation vers un autre site, ainsi que `SECURE_CROSS_ORIGIN_OPENER_POLICY="unsafe-none"`, qui désactive l'isolation des contextes de navigation. Choisir une politique adaptée aux besoins de compatibilité, sans affaiblir inutilement les protections du navigateur.

### Cookies de session et CSRF Django

La règle `COOKIE-003` signale les paramètres `SESSION_COOKIE_SECURE=False` et
`CSRF_COOKIE_SECURE=False`, y compris dans les dictionnaires de configuration et
les affectations annotées. En production HTTPS, ces cookies doivent être transmis
uniquement sur des connexions sécurisées. Les configurations locales de développement
peuvent nécessiter des valeurs différentes.

La règle `COOKIE-004` signale `SESSION_COOKIE_HTTPONLY=False` : le navigateur peut alors exposer le cookie de session au JavaScript de la page. En production, conserver `SESSION_COOKIE_HTTPONLY=True`. Ce contrôle ne signale pas `CSRF_COOKIE_HTTPONLY=False`, qui peut être nécessaire lorsque l'application lit le jeton CSRF côté JavaScript.

### Configuration de déploiement Django

La règle `CFG-002` signale les configurations explicitement risquées : redirection HTTPS
désactivée, protection MIME désactivée, HSTS sans durée positive ou `ALLOWED_HOSTS`
ouvert à tous les hôtes. Ces réglages doivent être vérifiés pour l'environnement de
production ; les besoins du développement local peuvent différer.

## Utilisation

```bash
# Analyser le code source (parallélisme automatique, jusqu'à 4 processus)
cedjscan ./mon-projet

# Forcer le mode séquentiel ou quatre workers
cedjscan ./mon-projet --workers 1
cedjscan ./mon-projet --workers 4

# Analyser le code et les dépendances déclarées
cedjscan ./mon-projet --dependencies

# Générer les rapports JSON et PDF
cedjscan ./mon-projet --json --pdf rapport.pdf

# Réutiliser le cache OSV sans réseau
cedjscan ./mon-projet --dependencies --dependencies-offline

# Choisir un dossier de cache OSV
cedjscan ./mon-projet --dependencies --dependency-cache-dir ./cache-osv

# Faire échouer la commande dès une faille de sévérité moyenne
cedjscan ./mon-projet --dependencies --fail-on moyenne
```

CEDJSCAN lit les versions exactes épinglées dans `requirements*.txt` et les fichiers de verrouillage PEP 751 (`pylock.toml` et `pylock.*.toml`). Il interroge directement l'API publique OSV ; aucun exécutable ni paquet `pip-audit` externe n'est requis. Les dépendances analysées ne sont ni installées ni exécutées.

Les réponses OSV sont mises en cache localement pendant sept jours par défaut. Après une première analyse en ligne, `--dependencies --dependencies-offline` réutilise ce cache sans effectuer de requête réseau. Si le cache est périmé, CEDJSCAN l'indique clairement et conserve les résultats disponibles ; sans entrée de cache en mode hors ligne, l'audit échoue au lieu d'annoncer un résultat propre. `--dependency-cache-dir` permet de choisir le dossier du cache. Les exigences non épinglées et les directives d'inclusion non résolues sont signalées comme ignorées.

Les fichiers `poetry.lock`, `Pipfile.lock` (Pipenv) et `uv.lock` ne sont pas encore pris en charge directement. Pour ces gestionnaires, exportez les dépendances vers un fichier compatible `requirements.txt` ou utilisez un lockfile PEP 751.

La sortie JSON produit un rapport versionné contenant la cible, la date UTC de génération, le nombre total de constats, leur répartition par sévérité, le niveau de risque le plus élevé observé et le détail des constats avec leurs correctifs. Le niveau de risque reprend la sévérité la plus élevée trouvée ; CEDJSCAN ne calcule pas de score numérique arbitraire. Le contrat du rapport 1.2 est décrit dans `docs/report-format.md` et formalisé par `schemas/report-1.2.schema.json`.

Codes de sortie : `0` = aucun constat au-dessus du seuil, `1` = constats détectés, `2` = erreur d'audit.

## Ligne de base, export SARIF et rapport client

### Ligne de base (`--baseline`)

Enregistrez le rapport d'un premier scan, puis comparez les scans suivants à cette référence :

```bash
cedjscan ./mon-projet --json --no-history > baseline.json

# Scans suivants : seuls les NOUVEAUX constats sont signalés
cedjscan ./mon-projet --baseline baseline.json
```

Avec une ligne de base :

- le rapport ne contient que les constats nouveaux par rapport à la référence ;
- les constats de la référence disparus du scan courant sont comptés comme **corrigés** ;
- le code de sortie ne tient compte que des nouveaux constats, ce qui permet de bloquer une CI sur les régressions sans être bloqué par la dette existante ;
- la clé d'un constat repose sur (règle, fichier, message) : un simple décalage de lignes n'est pas compté comme une régression.

### Export SARIF (`--sarif`)

```bash
cedjscan ./mon-projet --sarif rapport.sarif
```

Le format SARIF 2.1.0 est celui de GitHub Code Scanning : il suffit de l'envoyer avec `github/codeql-action/upload-sarif` pour voir les constats dans l'onglet **Security** du dépôt et dans les pull requests.

### Rapport client (`--client`, `--engagement`)

```bash
cedjscan ./mon-projet --client "ACME SARL" --engagement "AUD-2026-001" --pdf rapport-acme.pdf
```

Les métadonnées client et référence de mission sont inscrites dans le rapport JSON (`engagement`) et conservées dans l'historique : chaque analyse enregistrée reste rattachable à une mission.

## Tableau de bord web local

Installez l'option web puis démarrez le tableau de bord :

```bash
pip install -e ".[web]"
cedjscan --web
```

Ouvrez ensuite **http://127.0.0.1:5000** dans votre navigateur. Pour choisir un autre port :

```bash
cedjscan --web --port 5050
```

Le tableau de bord affiche les 20 dernières analyses de l'historique local, leur niveau de risque, le nombre de constats et le détail des vulnérabilités. Dans l'historique, utilisez la recherche pour retrouver une cible par son chemin et le filtre de risque pour isoler les analyses critiques, élevées, moyennes, faibles ou informatives ; les deux filtres peuvent être combinés et réinitialisés. Les commandes de filtrage sont disponibles en anglais, français, espagnol et allemand. Il est volontairement en lecture seule et écoute uniquement sur `127.0.0.1` : il n'expose pas le tableau de bord au réseau local ou à Internet. Il ne lance pas d'analyse depuis le navigateur.

## Historique des analyses

Chaque nouvelle installation enregistre les analyses au format JSON dans `~/.cedjscan/history` (dans le profil de l'utilisateur). Si l'ancien dossier `~/.secuscan/history` existe et qu'aucun dossier canonique n'existe, il est réutilisé automatiquement afin de préserver l'historique existant. Les rapports restent sur la machine et ne sont pas envoyés à un service externe. Sous POSIX, le dossier d'historique par défaut est protégé en mode `700` et les rapports en mode `600` afin de limiter l'accès aux autres comptes locaux.

```bash
# Afficher les analyses enregistrées
cedjscan --history

# Afficher le rapport JSON d'une analyse précise
cedjscan --show-history IDENTIFIANT

# Choisir un autre répertoire pour l'historique
cedjscan ./mon-projet --history-dir ./mes-rapports

# Désactiver l'enregistrement pour une analyse
cedjscan ./mon-projet --no-history
```

L'identifiant de chaque analyse est affiché après le scan. L'historique conserve le rapport structuré, la cible, la date, le niveau de risque et les constats. Les fichiers JSON peuvent être archivés ou exploités par d'autres outils.

## Limites connues

- L'analyse du code repose sur des règles statiques et une analyse partielle et conservative des flux de données : propagation locale, branches, helpers, certains attributs d'instances et appels directs à des fonctions importées entre modules sont suivis lorsque leur résumé statique est disponible. Il ne s'agit pas d'une analyse complète de programme ; les appels indirects complexes, imports dynamiques et chaînes de wrappers non résolues peuvent échapper à l'analyse.
- L'audit des dépendances prend en charge `requirements*.txt` et les fichiers PEP 751 `pylock.*.toml`. Les formats natifs `poetry.lock`, `Pipfile.lock` et `uv.lock` ne sont pas pris en charge directement.
- La sévérité DEP-001 est fixée à « haute » pour ne pas sous-estimer un avis OSV ; l'identifiant, un alias CVE et les versions corrigées sont affichés lorsqu'ils sont disponibles.
- Les constats doivent être vérifiés par un humain avant toute décision de mise en production.

- La règle SSRF couvre plusieurs formes d'appels reconnues à `requests` (y compris `requests.api`), `httpx`, `urllib.request`, `aiohttp`, `urllib3` (`request` et `urlopen` sur `PoolManager`) ainsi que `http.client` et les sockets. Elle suit aussi les paramètres contaminés transmis à des fonctions importées entre modules lorsque leur résumé est disponible ; les wrappers indirects ou dynamiques peuvent encore échapper à l'analyse. Le constat ne prouve pas à lui seul l'absence de validation d'hôte ou de redirection.
- La règle XXE cible l'activation explicite des entités externes SAX et les options dangereuses `resolve_entities=True` / `load_dtd=True` de `lxml.etree.XMLParser` ; elle ne couvre pas tous les parseurs XML ni toutes les configurations possibles.
- `CSRF-001` signale l'exemption `csrf_exempt` mais ne sait pas vérifier si une authentification par jeton ou une autre protection appropriée est appliquée.
- `REDIR-001` suit les destinations provenant des paramètres de requête vers `redirect()` de Flask ou Django ; il ne valide pas toutes les méthodes de construction d'URL ni les contrôles de redirection externes.
- `COOKIE-001` cible les noms de cookies qui semblent liés à une session ou à une authentification ; le contexte complet du navigateur et du déploiement doit être vérifié.

## Tests

```bash
pip install pytest
pytest
```

## Validation sur un projet de référence

### Mesures de rappel/précision — Phase 1

### Banc caché — 30 cas vulnérables et 30 cas sûrs

| Famille | TP | FN | Fausses alertes | TN | Rappel | Précision |
|---|---:|---:|---:|---:|---:|---:|
| CMD | 4 | 1 | 0 | 5 | 80% | 100% |
| COOKIE | 4 | 0 | 0 | 4 | 100% | 100% |
| IDOR | 4 | 0 | 0 | 4 | 100% | 100% |
| REDIR | 4 | 0 | 0 | 4 | 100% | 100% |
| SQLI | 5 | 0 | 0 | 5 | 100% | 100% |
| SSRF | 4 | 0 | 0 | 4 | 100% | 100% |
| XSS | 3 | 1 | 0 | 4 | 75% | 100% |

### Variantes de formes source

| Famille | Détectées | Testées | Variantes manquées |
|---|---:|---:|---|
| SQLI | 5 | 5 | aucune |
| CMD | 5 | 5 | aucune |
| XSS | 5 | 5 | aucune |
| SSRF | 5 | 5 | aucune |
| REDIR | 5 | 5 | aucune |
| COOKIE | 5 | 5 | aucune |
| IDOR | 3 | 5 | import_alias, helper |
| SEC | 5 | 5 | aucune |
| CRYPTO | 5 | 5 | aucune |
| DESER | 5 | 5 | aucune |
| EVAL | 4 | 5 | import_alias |
| JWT | 4 | 5 | intermediate |
| ARCHIVE | 3 | 5 | intermediate, helper |
| TMP | 5 | 5 | aucune |
| PATH | 5 | 5 | aucune |
| XXE | 4 | 5 | intermediate |
| CSRF | 4 | 5 | intermediate |
| TLS | 5 | 5 | aucune |
| CFG | 5 | 5 | aucune |
| UPLOAD | 4 | 5 | import_alias |
| PARSE | 5 | 5 | aucune |
| DEP | 5 | 5 | aucune |
| DATA | 5 | 5 | aucune |

#### Par identifiant de règle

| Règle | Détectées | Testées | Variantes manquées |
|---|---:|---:|---|
| SQLI-001 | 3 | 5 | intermediate, helper |
| SQLI-002 | 2 | 5 | import_alias, f_string, class_method |
| CMD-001 | 2 | 5 | intermediate, f_string, class_method |
| CMD-002 | 3 | 5 | import_alias, helper |
| CMD-003 | 5 | 5 | aucune |
| XSS-001 | 2 | 5 | intermediate, f_string, class_method |
| XSS-002 | 5 | 5 | aucune |
| XSS-003 | 2 | 5 | import_alias, f_string, helper |
| XSS-010 | 5 | 5 | aucune |
| SSRF-001 | 5 | 5 | aucune |
| REDIR-001 | 5 | 5 | aucune |
| COOKIE-001 | 5 | 5 | aucune |
| COOKIE-002 | 5 | 5 | aucune |
| COOKIE-003 | 5 | 5 | aucune |
| COOKIE-004 | 5 | 5 | aucune |
| IDOR-001 | 3 | 5 | import_alias, helper |
| SEC-001 | 1 | 5 | import_alias, intermediate, f_string, helper |
| SEC-002 | 5 | 5 | aucune |
| CRYPTO-001 | 5 | 5 | aucune |
| CRYPTO-002 | 3 | 5 | intermediate, helper |
| DESER-001 | 5 | 5 | aucune |
| DESER-002 | 5 | 5 | aucune |
| EVAL-001 | 4 | 5 | import_alias |
| EVAL-002 | 4 | 5 | import_alias |
| JWT-001 | 4 | 5 | intermediate |
| JWT-002 | 3 | 5 | intermediate, f_string |
| ARCHIVE-001 | 3 | 5 | intermediate, helper |
| TMP-001 | 5 | 5 | aucune |
| PATH-001 | 5 | 5 | aucune |
| XXE-001 | 4 | 5 | intermediate |
| CSRF-001 | 4 | 5 | intermediate |
| TLS-001 | 4 | 5 | intermediate |
| TLS-002 | 5 | 5 | aucune |
| TLS-003 | 3 | 5 | intermediate, helper |
| CFG-001 | 3 | 5 | intermediate, f_string |
| CFG-002 | 5 | 5 | aucune |
| CFG-003 | 4 | 5 | f_string |
| UPLOAD-001 | 3 | 5 | import_alias, helper |
| UPLOAD-002 | 2 | 5 | import_alias, intermediate, helper |
| UPLOAD-003 | 4 | 5 | import_alias |
| PARSE-001 | 5 | 5 | aucune |
| DEP-001 | 5 | 5 | aucune |
| DATA-001 | 5 | 5 | aucune |

### Références publiques — revue manuelle

| Projet | TP | FP | Conditionnels | FN | Rappel | Précision |
|---|---:|---:|---:|---:|---:|---:|
| pygoat | 56 | 12 | 1 | 0 | 100% | 82% |
| flask_webgoat | 8 | 0 | 0 | 0 | 100% | 100% |
| vulpy_bad | 8 | 3 | 2 | 0 | 100% | 73% |
| vulpy_good | 7 | 1 | 2 | 0 | 100% | 88% |

### Applications propres

- Flask et Django : 0 constat sur les exemples propres.
- Requests : 0 constat élevé/critique ; 1 candidat de sévérité inférieure.

> Le rappel/précision du banc caché mesure uniquement les 60 cas synthétiques étiquetés. Les projets publics sont des snapshots épinglés et triés manuellement ; ces chiffres ne constituent pas une garantie de précision en production.

Le workflow GitHub Actions **Reference security scan** analyse des instantanés épinglés de [PyGoat](https://github.com/vulnerable-apps/pygoat), de [Flask WebGoat](https://github.com/ShiftLeftSecurity/flask-webgoat) et de [VulPy](https://github.com/fportantier/vulpy), dans ses répertoires bad/ et good/. Les constats sont comparés à une liste de revue manuelle versionnée ; les seuils bloquent les nouvelles alertes non triées et les régressions de rappel. Le répertoire good/ de VulPy n'est pas présumé propre.

Le workflow **Clean application scan** contrôle aussi des exemples Flask/Django propres et le code source de [Requests](https://github.com/psf/requests), épinglé sur un commit précis. Aucun projet cible n'est exécuté et ses dépendances ne sont pas installées. Le scan Requests conserve un candidat UPLOAD-003 de sévérité informative lié à l'objet client request.files, sans constat élevé/critique.

Les rapports JSON sont conservés comme artefacts GitHub pendant 30 jours. Les benchmarks synthétiques et les revues manuelles ne constituent ni une certification ni une preuve d'absence de faux négatifs.

## Préparation d'une livraison

- Guide d'installation des distributions : [`docs/installation.md`](docs/installation.md).
- Contrôles préalables à une livraison : [`docs/release-checklist.md`](docs/release-checklist.md).
- Les tags `v*` déclenchent le workflow de construction et de vérification des artefacts ; celui-ci ne publie pas automatiquement sur PyPI et ne crée pas de release publique.

## Licence

CEDJSCAN est un logiciel propriétaire. **Tous droits réservés.** Aucune autorisation de copier, modifier, redistribuer ou exploiter le logiciel, notamment à des fins commerciales, n'est accordée sans autorisation écrite préalable du titulaire des droits. Consultez le fichier `LICENSE` à la racine du dépôt.


## Identifiants techniques et compatibilité

Le paquet Python canonique est `cedjscan`, le dossier source est `cedjscan/` et la commande recommandée est `cedjscan`. L'ancien namespace `secuscan` et la commande `secuscan` restent disponibles comme alias de compatibilité. Les rapports historiques identifiés par `"tool": "secuscan"` et l'ancien dossier `~/.secuscan/history` restent acceptés.


## Analyse incrémentale Git (phase 4.3)

Depuis un dépôt Git local, utilisez une référence existante pour limiter les constats aux fichiers modifiés et à leurs dépendants Python directs ou transitifs :

```bash
cedjscan . --changed-since main
cedjscan ./mon-projet --changed-since v1.2.0 --workers 4
```

Les modifications non validées (indexées ou dans le répertoire de travail) sont prises en compte. Les fichiers supprimés sont ignorés ; les renommages suivent leur nouveau chemin. Les modules Python non sélectionnés restent disponibles comme contexte d'import, sans produire de constats dans le résultat incrémental. Les migrations SQL sont traitées ensemble lorsqu'une migration est modifiée. Cette option ne se combine pas avec `--fix` ou `--apply`.



## Catalogue YAML des flux de sécurité (phase 5.1)

Les sources, puits et assainisseurs communs sont déclarés dans `cedjscan/rules/flow_rules.yaml`, chargé avec `yaml.safe_load` et validé avant l'analyse :

- `frameworks.*.request_fields` : attributs d'entrée reconnus pour Django, Flask, FastAPI et aiohttp.
- `frameworks.*.html_response_sinks` : constructeurs de réponses HTML, arguments du corps et paramètres de type de contenu.
- `sql.sinks` : méthodes d'exécution SQL à contrôler.
- `ssrf.sinks` : modules, méthodes et index de l'argument URL ; `client_factories` décrit les fabriques de clients HTTP.
- `xss.escapers` et `xss.formatters` : fonctions d'échappement/formatage ; les puits HTML non sûrs, templates dynamiques et environnements Jinja sont également déclarés.

Pour ajouter un puits HTTP, ajoutez son module et la position de son argument dans `ssrf.sinks`. Pour ajouter un assainisseur, ajoutez son nom qualifié dans `xss.escapers`. Pour une nouvelle réponse HTML, ajoutez une entrée `html_response_sinks` au framework concerné. Le moteur reste inchangé ; le schéma versionné rejette les configurations mal formées ou ambiguës.

## Banc de performance CI (phase 4.4)

La CI génère un projet Python de **100 000 lignes réparties sur 100 fichiers** et répète trois analyses avec quatre processus, sans réutiliser le cache ; la médiane des trois mesures est retenue. Le scan doit rester sous 30 secondes. Une référence mesurée sur le runner Ubuntu 22.04 / Python 3.12 fixe aussi une alerte de régression à +20 % : référence initiale 3,034 s, seuil actuel 3,641 s. Le rapport JSON est publié comme artefact de la CI. Ces temps sont des mesures du runner CI, pas une promesse de durée identique sur toutes les machines.



## Catalogue YAML des flux de sécurité (phase 5.1)

Les sources de requêtes, les puits et les assainisseurs des trois familles SQLi, SSRF et XSS sont centralisés dans `cedjscan/rules/flow_rules.yaml` :

- **Sources** : champs de requête utilisés par Django, Flask, FastAPI et aiohttp.
- **SQLi** : noms des méthodes considérées comme puits SQL.
- **SSRF** : modules, méthodes, position de l'argument URL et fabriques de clients HTTP reconnus.
- **XSS** : fonctions d'échappement HTML, formateurs sûrs, réponses HTML, API qui désactivent l'échappement, puits de templates et environnements Jinja.

Le moteur charge ce fichier avec `yaml.safe_load`, valide sa version et son schéma avant toute utilisation, puis conserve le catalogue en mémoire. Le fichier YAML est inclus dans les distributions wheel et sdist. Cette séparation permet d'ajouter ou de corriger un nom de source, de puits ou d'assainisseur dans les données sans modifier le moteur AST ; les décisions d'analyse et le suivi du flux restent exécutés par le code Python.

Les tests vérifient les quatre familles de sources framework, les positions des arguments HTTP, les assainisseurs, l'ajout de nouveaux puits/sinks par YAML et la conservation des constats existants.


## Fuzzing de robustesse (phase 5.2)

La suite CI exécute un corpus déterministe de **10 000 fragments Python** générés avec la seed `20261231`. Il couvre les expressions et appels imbriqués, compréhensions, f-strings, Unicode, caractères de contrôle, chaînes longues et autres formes pathologiques. Les fragments sont répartis sur 100 modules ; un fichier syntaxiquement invalide est ajouté pour vérifier que `PARSE-001` n'interrompt pas l'analyse des autres fichiers.

Chaque fichier est analysé séparément et chronométré : la porte échoue si un seul scan dépasse **5 secondes**. Le sous-processus du corpus complet est également limité à 30 secondes. Ce test ne désactive ni ne réduit les seuils de qualité ou de couverture.
