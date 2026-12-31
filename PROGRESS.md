# PROGRESS.md

Dernière mise à jour : 2026-12-31

## Fait

### Phase 0 — fermer les défauts connus (terminée)
- 0.1 REDIR-001 : quatre cas vulnérables détectés ; quatre cas sûrs non signalés. Les gardes « chemin relatif seulement », allowlists, url_for/reverse et constantes sont reconnus.
- 0.2 COOKIE-001 : quatre cas vulnérables détectés ; zéro alerte sur les cas sûrs. Les options explicites de `**dict` local sont résolues ; `delete_cookie` est ignoré.
- 0.3 IDOR-001 : sept cas vulnérables détectés ; zéro alerte sur les cas sûrs. Couverture des suppressions ORM, récupérations d'objets, alias de requête, filtres propriétaires, gestionnaires liés et routes publiques explicites.
- Six tests d'acceptation `tests/test_user_corpus.py` réussis. La règle IDOR-001 reste expérimentale jusqu'à une mesure plus large.

### Phase 1 — mesurer honnêtement (terminée)
- 1.1 Banc caché séparé du corpus de développement : 30 cas vulnérables et 30 cas sûrs, répartis sur sept familles. `make bench-hidden` calcule rappel, précision et fausses alertes par famille et fait échouer la CI hors seuil.
- Résultats du banc caché : SQLI 5/5 (100 % rappel), CMD 4/5 (80 %), XSS 3/4 (75 %), SSRF 4/4, REDIR 4/4, COOKIE 4/4 et IDOR 4/4 ; zéro fausse alerte sur les 30 cas sûrs.
- 1.2 Générateur de 115 variantes : 23 familles, 43 identifiants de règle actifs, cinq variantes par règle. La revue complète a ajouté CMD-003, XSS-002 et DATA-001 au registre initial. Le rapport indique les variantes manquées ; il ne masque pas les règles à faible détection. Les résultats détaillés sont publiés dans le README.
- Variantes à surveiller : SEC-001 1/5 ; SQLI-002 2/5 ; XSS-001 et XSS-003 2/5 chacun ; IDOR-001 3/5 ; UPLOAD-002 2/5 ; ARCHIVE-001 3/5 ; CRYPTO-002 3/5. CMD-003, XSS-002 et DATA-001 sont chacun détectés 5/5. Les autres résultats sont dans le tableau du README.
- 1.3 Seuils CI actifs sur le banc caché, PyGoat et VulPy ; liste de revue manuelle versionnée, toute nouvelle alerte non triée échoue. Test de porte volontairement cassée réussi.
- Références épinglées et triées manuellement : PyGoat 56 TP / 12 FP / 1 conditionnel (82 % précision) ; Flask WebGoat 8 TP / 0 FP (100 %) ; VulPy bad 8 TP / 3 FP / 2 conditionnels (73 %) ; VulPy good 7 TP / 1 FP / 2 conditionnels (88 %). Le répertoire VulPy good n'est pas présumé propre.
- Baselines propres : exemples Flask et Django à zéro constat ; Requests à zéro constat élevé/critique, avec un candidat informatif UPLOAD-003 lié à l'objet client `request.files`.
- Tableau « rappel / précision par famille », variantes par identifiant de règle et résultats de revue publique générés puis publiés dans README.
- CI finale : 733 tests réussis sur Python 3.10 à 3.14 ; couverture 95,49 % sur Python 3.12 ; ruff et mypy réussis ; auto-analyse CEDJSCAN à zéro constat ; benchmark de contrôle d'accès réussi ; analyse des 83 fichiers Flask sous le seuil de 10 secondes.

### Travaux antérieurs conservés
- Modularisation du moteur achevée et PR #214 fusionnée.
- Préparation des distributions wheel/sdist et validation de la préversion `v0.1.1rc1` ; aucun dépôt PyPI ni GitHub Release publique.
- PR #221 IDOR-001, PR #219 SEC-001, PR #223 validation runtime SSRF et revues source FastAPI/Flask/Django documentées.
- Candidat SSRF Pingback XML-RPC de Zinnia toujours non confirmé dans l'application complète ; aucun changement de règle fondé sur une hypothèse non mesurée.

## Phases terminées récemment

### Phase 2 — gagner la confiance de l'utilisateur (terminée)
- 2.1 Chemin de données ajouté à chaque constat : source → affectations/étapes → puits. Propagation des origines dans les alias locaux et affectations augmentées ; chemin de configuration générique pour les règles statiques.
- Sortie texte, JSON (schéma 1.3) et SARIF 2.1.0 (`codeFlows/threadFlows`) exposent le chemin. Le schéma 1.2 est conservé pour les anciens rapports.
- Dix cas de flux testés (SSRF direct/alias, SQLi direct/variable, PATH, REDIR, XSS, IDOR, CSRF et CFG) ; tests de conservation dans texte/JSON/SARIF.
- CI Phase 2.1 : 745 tests réussis sur Python 3.10 à 3.14 ; couverture 95,61 % sur Python 3.12 ; ruff et mypy réussis ; auto-analyse CEDJSCAN à zéro constat ; scans propres, bancs caché/référence et benchmark d'accès réussis.
- Limite documentée : les appels interprocéduraux peuvent être résumés comme une propagation par fonction locale ; les chemins expliquent l'analyse statique et ne prouvent pas l'exploitabilité.

- 2.2 Confiance par constat terminée : `high`, `medium`, `low`, distincte de la sévérité. Politique centralisée ; `IDOR-001` et `DATA-001` sont expérimentales et ne peuvent jamais être `high`. Les niveaux figurent dans texte, JSON 1.4, SARIF, PDF et tableau de bord.
- Filtre CLI `--min-confidence low|medium|high` (défaut `low`) ; seuil consigné dans le rapport JSON. Les schémas 1.2 et 1.3 restent disponibles.
- CI Phase 2.2 : 750 tests réussis sur Python 3.10 à 3.14 ; couverture 95,60 % sur Python 3.12 ; ruff/mypy, auto-analyse, corpus labellisé, scans propres et benchmarks réussis.

- 2.3 Ignorances ciblées terminées : commentaire précédent ou inline `# cedjscan: ignore[RULE-001] raison`, raison obligatoire, règle reconnue et cible vérifiée ; une seule alerte correspondante est supprimée. Directive inconnue, mal formée ou obsolète refusée.
- Configuration projet `cedjscan.toml` chargée automatiquement ou via `--config` : exclusions supplémentaires, inclusion explicite des tests, activation/désactivation de règles, seuils de confiance et de gravité. Validation stricte des clés, types et identifiants ; options CLI prioritaires.
- Dossiers `tests`, `test` et `fixtures` exclus par défaut ; les scans ciblant explicitement un dossier de tests restent possibles. Aucun changement des règles de détection.
- CI Phase 2.3 : 762 tests réussis sur Python 3.10 à 3.14 ; couverture 95,24 % sur Python 3.12 ; ruff et mypy réussis ; auto-analyse à zéro constat ; corpus labellisé, scans propres Flask/Django/Requests, banc caché, benchmark de contrôle d'accès et scans de référence réussis.

### Phase 2.4 — corrections automatiques prudentes (terminée)
- `--fix` génère un diff en aperçu sans écrire dans le projet ; le diff est envoyé sur stderr pour préserver le JSON.
- `--fix --apply` écrit seulement les correctifs prévus et vérifiés par une nouvelle analyse ; `--apply` seul est refusé.
- Correctifs vérifiés : YAML direct vers `safe_load/safe_load_all` ou `SafeLoader` ; `verify=False` vers `True` ; cookies sensibles avec ajout/activation de `secure=True` et `httponly=True` ; f-string SQL simple paramétrée avec `?` uniquement si le pilote SQLite et la connexion sont reconnus sans réaffectation.
- Les expressions SQL complexes, concaténations, dialectes inconnus, alias d'import YAML non reconnus et options de cookie dynamiques ne sont pas modifiés automatiquement. Aucun changement de règle de détection.
- Les correctifs sont validés par un scan sur copie temporaire avant aperçu ou application ; les fichiers UTF-8 avec BOM sont préservés.
- CI Phase 2.4 : 800 tests réussis sur Python 3.10 à 3.14 ; couverture 95,17 % sur Python 3.12 ; ruff/mypy réussis ; auto-analyse à zéro constat ; bancs caché/référence, accès, scans propres et garde de performance des 83 fichiers réussis.

### Phase 3.1 — PostgreSQL / Supabase (terminée)
- Le moteur analyse les fichiers `.sql` ensemble et résout les états RLS, politiques, grants, fonctions SECURITY DEFINER et `ALTER FUNCTION` à travers plusieurs migrations.
- Cinq règles expérimentales, toujours plafonnées à confiance `low` : DB-001 table publique sans RLS avec grant anon/public ; DB-002 politique RLS ouverte pour anon/public ; DB-003 SECURITY DEFINER sans search_path ; DB-004 grant d'écriture large dans un contexte non protégé ; DB-005 fonction SECURITY DEFINER publique explicitement exécutable par anon/public.
- Les règles restent conservatrices : pas d'alerte pour les tables du schéma privé, les droits réservés à authenticated/service_role ou une politique `AS RESTRICTIVE`. Les mots SQL dans les chaînes et les corps dollar-quoted ne sont pas analysés comme des instructions.
- Corpus : 8 cas vulnérables et 8 cas sûrs ; tests inter-migrations, grants sur toutes les tables/fonctions, privilèges par défaut, signatures avec paramètres, commentaires, chaînes, politiques restrictives et garde de performance sur 83 fichiers SQL.
- CedjVendo : scan réel par CEDJSCAN du snapshot privé épinglé `gestion-stock@20fd4514831deafd90c86964ef3fb79832eb9976` ; run GitHub Actions `52391730112` réussi. 23 migrations, 10 tables publiques (la feuille de route indiquait 8), les 10 avec RLS ; zéro constat DB-001 à DB-005. La branche de validation temporaire a été réinitialisée ; aucun fichier de `main` CedjVendo n'a été modifié.
- CI Phase 3.1 : 822 tests réussis sur Python 3.10 à 3.14 ; couverture 95,17 % sur Python 3.12 ; ruff/mypy réussis ; auto-analyse à zéro constat ; scans propres, banc caché/référence et benchmark d'accès réussis.

### Phase 3.2 — Android / Flutter (terminée)
- Le scan de projet prend en charge les manifestes nommés `AndroidManifest.xml` et les fichiers Dart `.dart`.
- Cinq règles expérimentales plafonnées à confiance `low` : ANDROID-001 sauvegarde activée ou valeur par défaut ; ANDROID-002 composants exportés sans permission ; ANDROID-003 trafic HTTP autorisé dans le manifeste ou URL HTTP codée en dur en Dart ; ANDROID-004 deep link à schéma personnalisé sans hôte restrictif ; ANDROID-005 secret enregistré dans SharedPreferences.
- Le parseur XML n'exécute rien et convertit un manifeste mal formé/inaccessible en PARSE-001. Le lexer Dart ignore les commentaires tout en conservant les URL HTTP dans les chaînes et leurs positions de ligne.
- Corpus : six cas vulnérables et six cas sûrs. Tests supplémentaires pour composants exportés, permissions de fournisseur, activité launcher, commentaires multilignes, chaînes triple/échappées, stockage sécurisé, HTTP local, fichier illisible et plafond de confiance.
- Limites documentées : valeurs Android résolues depuis les ressources, validation dynamique des routes de deep link, alias indirects de SharedPreferences et analyse interprocédurale Dart ne sont pas couverts. Les règles restent expérimentales.
- CI Phase 3.2 : 833 tests réussis sur Python 3.10 à 3.14 ; couverture 95,32 % sur Python 3.12 ; module Android/Flutter à 100 % ; ruff/mypy, auto-analyse, corpus, scans propres, banc caché/référence et benchmark d'accès réussis.

**Phases 2, 3.1 à 3.4, 4.1 à 4.4 et 5.1 terminées. Phase en cours : 5.2 — fuzzing de 10 000 entrées.**

### Phase 3.3 — détection des secrets (terminée)
- `SEC-001` reconnaît les formats de jetons Telegram, Stripe (live/test), GitHub (classiques et fine-grained) et JWT ; ajoute une mesure d'entropie de Shannon pour les longues valeurs dans un contexte sensible et des exclusions pour placeholders, URL et valeurs faibles.
- Corpus étiqueté : 40 chaînes positives au format réaliste et 40 chaînes négatives (exemples, placeholders, URL, valeurs faibles et noms proches). Résultat : 40/40 positives détectées et 40/40 négatives ignorées, soit 100 % de précision et de rappel sur ce corpus synthétique uniquement ; aucune clé de production utilisée.
- Option `--git-history` : analyse des ajouts des 500 derniers commits des références locales ; limites strictes de 30 secondes et 8 Mio, cette dernière appliquée pendant la lecture en flux. Teste aussi un secret ajouté puis retiré dans un commit ultérieur et le refus d'un historique dépassant la limite. Les valeurs secrètes ne sont jamais affichées dans les constats.
- Limites : les résultats du corpus synthétique ne garantissent pas la précision sur des dépôts de production ; les secrets qui ne correspondent ni aux signatures ni à une affectation sensible de forte entropie peuvent ne pas être détectés. L'analyse Git est locale et ne récupère pas les branches distantes non présentes.
- CI Phase 3.3 : 918 tests réussis sur Python 3.10 à 3.14 ; couverture 95,10 % sur Python 3.12 (95,15 % sur Python 3.10) ; ruff/mypy, auto-analyse sans constat, corpus labellisé, scans propres Flask/Django/Requests, banc caché, scans de référence et benchmark de contrôle d'accès réussis.
### Phase 3.4 — audit intégré des dépendances (terminée)
- Remplacement de l'appel externe `pip-audit` par des requêtes natives à l'API publique OSV pour l'écosystème PyPI (`POST /v1/query`), avec pagination et normalisation PEP 503 des noms.
- Manifestes pris en charge : `requirements*.txt` avec versions exactes et lockfiles PEP 751 `pylock.toml` / `pylock.*.toml`. Les dépendances non épinglées et directives d'inclusion non résolues sont signalées comme ignorées ; `poetry.lock`, `Pipfile.lock` et `uv.lock` restent hors périmètre.
- Cache local par paquet/version, fraîcheur de 7 jours ; `--dependencies-offline` n'effectue aucune requête réseau, utilise les entrées périmées avec avertissement et refuse de déclarer un résultat propre si une entrée manque. `--dependency-cache-dir` permet de choisir le cache.
- Cas de validation Flask `0.12.2` : avis OSV `PYSEC-2018-66`, alias `CVE-2018-1000656`, version corrigée `0.12.3`. Les erreurs réseau/cache sont conservées comme états `not_run`, `partial` ou `failed`, jamais transformées en audit propre.
- CI Phase 3.4 : 927 tests réussis sur Python 3.10 à 3.14 ; couverture de 95,34 % à 95,39 % selon la version ; ruff/mypy, auto-analyse, banc caché, scans de référence, baselines propres et benchmark de contrôle d'accès réussis (12 contrôles).
- Limites : seuls les packages PyPI à version exacte sont interrogés ; la couverture dépend des avis publiés dans OSV et le cache hors ligne ne peut pas connaître les avis publiés après sa dernière actualisation.
### Phase 4.1 — cache par empreinte (terminée)
- Cache activé par défaut, une entrée par fichier ; empreinte SHA-256 du contenu et version du moteur.
- Cache également les résumés de fonctions Python et les listes d'import ; l'empreinte d'un consommateur inclut les résumés des modules importés, de sorte qu'un changement de résumé invalide le consommateur concerné.
- Résultats Python, fichiers indépendants et groupe de migrations SQL réutilisés ; écritures JSON atomiques, cache illisible/corrompu ignoré et erreur de cache non bloquante.
- Validation : test de seconde analyse inchangée sous 10 % du temps de la première ; 937 tests réussis sur Python 3.10–3.14, couverture 95,39–95,43 %, ruff/mypy et 12 contrôles CI réussis.

### Phase 4.2 — parallélisme déterministe (terminée)
- Analyse des fichiers indépendants avec ProcessPoolExecutor, jusqu'à quatre workers ; résultats fusionnés par chemin trié.
- Interface Python et CLI : `workers=1|4` et `--workers 1|4`.
- Égalité stricte des constats séquentiels et parallèles vérifiée ; benchmark CPU multi-modules imposant un gain mesuré ≥2× réussi (seuil inchangé).
- Préparation AST optimisée sans supprimer les résumés des modules locaux importés ; propagation inter-fichiers et invalidation du cache conservées.
- Dernier commit de validation : `897330aef29ae9fa1f6fceb975e5cd1a8e3c831b`. CI complète verte sur Python 3.10–3.14 : 943 tests réussis, couverture 95,07 %, ruff/mypy, auto-analyse à zéro constat, bancs caché/référence, scans propres et benchmark contrôle d'accès réussis.
- Le test de cache chaud et le benchmark parallèle ont conservé leurs seuils obligatoires ; aucun seuil n'a été abaissé.

### Phase 4.3 — mode incrémental (terminée)
- Option CLI `--changed-since <git-ref>` : validation stricte des références ; prise en compte des fichiers suivis modifiés/renommés et des fichiers non suivis ; exclusion des fichiers supprimés des constats.
- Graphe d'import Python construit par AST : dépendants directs et transitifs, imports absolus/relatifs et initialisateurs de packages ; les modules supprimés restent dans le graphe pour sélectionner leurs appelants.
- Les modules Python non sélectionnés restent disponibles comme contexte pour les résumés inter-fichiers, mais ne produisent aucun constat. Les migrations SQL sont analysées ensemble lorsqu'une migration est touchée ; le cache existant reste compatible.
- Protections : références Git invalides, répertoire non Git, erreurs d'inspection Git, chemins hors dépôt, liens symboliques et alias de répertoire symbolique exclus.
- Tests : CLI, cache chaud, imports de packages, dépendants transitifs, fichiers non Python, non suivis, renommages/suppressions et traversées de chemins.
- CI complète : 960 tests réussis sur Python 3.12 ; 959 réussis et 1 test chronométré ignoré sur Python 3.10, 3.11, 3.13 et 3.14. Couverture 95,23 % à 95,27 % ; ruff/mypy, auto-analyse, corpus caché, scans de référence et benchmark de contrôle d'accès réussis.

### Phase 4.4 — banc de performance CI (terminée)
- Nouveau banc `tests/bench_scale.py` : génération déterministe de 100 000 lignes sur 100 fichiers, analyse avec quatre processus et cache désactivé.
- Trois mesures indépendantes sont réalisées ; la médiane est comparée à la limite absolue de 30 secondes et à la référence +20 %. Le rapport JSON est téléversé comme artefact CI.
- Référence de calibration Ubuntu 22.04 / Python 3.12 : 3,034 s ; seuil de régression : 3,641 s. Exécution de contrôle avec référence : médiane 1,728 s, zéro constat, porte réussie.
- CI finale de la phase : banc 100k réussi, tests multi-Python et contrôles de qualité/sécurité réussis. Le benchmark CPU de 4.2 conserve son seuil ≥2× et s'exécute sur Python 3.12 uniquement ; les tests fonctionnels restent dans toute la matrice.

### Phase 5.1 — règles pilotées par des données YAML (terminée)
- Catalogue versionné `cedjscan/rules/flow_rules.yaml`, chargé avec `yaml.safe_load` et validé avant utilisation : version, quatre frameworks attendus, types, clés, doublons, noms qualifiés et indices d'arguments HTTP contrôlés. Le catalogue est mis en cache en mémoire et inclus dans les distributions wheel/sdist.
- Sources de requêtes externalisées pour Django, Flask, FastAPI et aiohttp ; puits SQLi, API HTTP/positions d'URL et fabriques de clients SSRF ; assainisseurs, formateurs, réponses HTML, API HTML non sûres, templates et environnements Jinja externalisés pour XSS. Les ensembles historiques sont conservés ; aucune nouvelle règle de détection ni seuil n'a été introduit.
- Moteur raccordé au catalogue dans `scanner.py`, `taint_analysis.py`, `call_rules.py`, `import_analysis.py`, `visitor_support.py` et `rule_constants.py`. Dépendance runtime déclarée : `PyYAML>=6.0,<7`.
- Tests de contrat du YAML, des quatre sources framework, des puits et arguments HTTP, des fabriques de clients, des assainisseurs, des puits de réponse HTML et de l'ajout d'une règle par simple modification YAML ; les corpus de détection existants restent inchangés.
- CI finale : 999 tests réussis sur Python 3.12 ; 998 réussis et 1 test chronométré ignoré sur Python 3.10, 3.11, 3.13 et 3.14. Couverture 95,51 % à 95,55 % ; ruff/mypy, auto-analyse, corpus caché, références, scan propre, contrôle d'accès et banc de performance réussis.

### Phase 5.2 — fuzzing déterministe (terminée)
- Générateur reproductible avec seed fixe `20261231` : 10 000 fragments Python valides et pathologiques, répartis sur 100 modules, plus un fichier syntaxiquement invalide. Variantes : expressions imbriquées, appels, compréhensions, f-strings, Unicode, caractères de contrôle et chaînes longues.
- Chaque fichier est analysé séparément avec `scan_python_file` et chronométré ; le test échoue si un seul dépasse 5 secondes. Un sous-processus protège aussi l'ensemble du corpus avec un timeout global de 30 secondes.
- Résultat : les 10 000 entrées sont traitées sans exception non gérée ; le fichier volontairement invalide produit exactement un `PARSE-001` et n'interrompt pas les autres analyses.
- CI finale : 1 000 tests réussis sur Python 3.12 ; 999 réussis et 1 test chronométré ignoré sur Python 3.10, 3.11, 3.13 et 3.14. Couverture 95,53 % à 95,56 % ; ruff/mypy, auto-analyse, corpus caché, références, scan propre, contrôle d'accès et banc de performance réussis.

### Phases restantes
- Phase 5.3 : ruff/mypy, complexité maximale 15 et fonctions de moins de 100 lignes.
- Phase 5.4 : SECURITY.md, CONTRIBUTING.md, CHANGELOG.md et limites/documentation des règles.
- Phase 6.1–6.4 : GitHub Action et hook pre-commit, commentaires différentiels de PR, publication PyPI avec publication de confiance, rapport client PDF de trois pages maximum.

## Décisions et limites

- Priorité à la précision : les faux positifs identifiés dans PyGoat/VulPy restent comptés et documentés ; ils ne sont pas masqués pour faire passer la CI.
- Les mesures de rappel/précision du banc caché ne valent que pour les 60 cas synthétiques étiquetés.
- Les chiffres des projets publics sont des mesures sur snapshots épinglés et revue manuelle, pas une garantie de précision en production.
- Les variantes manquées sont conservées comme limites visibles ; aucune règle n'a été modifiée uniquement pour faire passer le générateur.
- La licence du dépôt reste propriétaire. Aucune publication ou remise commerciale ne doit intervenir avant clarification écrite des droits de distribution et des conditions.

## SUITE

1. Phase 5.3 : vérifier ruff, mypy, complexité ≤ 15 et fonctions ≤ 100 lignes.
2. Phase 5.4 : compléter SECURITY.md, CONTRIBUTING.md, CHANGELOG.md et la documentation des limites/règles.
3. Phase 6.1–6.4 : Action GitHub/pre-commit, commentaires de PR différentiels, publication PyPI de confiance et rapport PDF client.
