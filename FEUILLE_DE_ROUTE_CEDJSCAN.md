# Feuille de route CEDJSCAN

Objectif : un analyseur de sécurité **précis, rapide et exploitable**, avant d'être exhaustif.
Principe directeur : une alerte fausse coûte plus cher qu'une faille ratée en V1.

## Règles de travail (à lire à chaque reprise)

1. Traiter les tâches **dans l'ordre**, une phase après l'autre. Ne pas passer à la phase suivante
   tant que les critères de la phase en cours ne sont pas atteints.
2. Tenir à jour `PROGRESS.md` : fait / en cours / reste à faire / décisions prises.
   Si le travail doit s'arrêter, écrire `SUITE` et la liste exacte du reste.
3. Toute règle nouvelle ou modifiée = **au moins 2 cas vulnérables et 2 cas sûrs** étiquetés
   (`# VULN <FAMILLE>` / `# SAFE`) + un test. Statut « expérimental » tant qu'elle n'est pas mesurée.
4. Ne jamais modifier un fichier `*_vuln.py` / `*_safe.py` pour faire passer un test.
5. Après chaque lot : `pytest` complet, auto-analyse propre, mesure de performance, `ruff` et `mypy`.
6. Ne rien renommer sans le signaler. Aucun secret dans le code. Hypothèses notées dans `PROGRESS.md`.

## Garde-fous permanents (valables pour toutes les tâches)

- Tous les tests existants passent ; couverture ≥ 95 %.
- Aucune entrée ne fait planter le scan : un fichier illisible devient une alerte `PARSE-001`.
- Analyse de Flask (83 fichiers) < 10 s ; aucune régression > 20 % sur le banc de performance.
- Sorties déterministes (deux analyses identiques donnent le même résultat).

---

## Phase 0 : fermer les défauts connus (priorité absolue)

Fichiers fournis : `tests/fixtures/user_corpus/` et `tests/test_user_corpus.py` (6 tests).

| # | Tâche | Critère de réussite | Taille |
|---|---|---|---|
| 0.1 | **REDIR-001** : reconnaître les gardes (`url_has_allowed_host_and_scheme`, liste blanche, `url_for`/`reverse`, constante, « chemin relatif seulement ») | 0 fausse alerte sur `redir_safe.py` ; toutes les lignes `VULN` de `redir_vuln.py` détectées | S |
| 0.2 | **COOKIE-001** : détecter `set_cookie` sans `secure`/`httponly`/`samesite` sur `HttpResponse`/`JsonResponse` ; accepter `**dict` qui définit les options ; ignorer `delete_cookie` | `cookie_vuln.py` 4/4, `cookie_safe.py` 0 alerte | S |
| 0.3 | **IDOR-001** : ajouter `filter(pk=…).delete()`, `get_object_or_404(Model, pk=…)` sans propriétaire, `filter_by(id=…).delete()`, `get_or_404(id)` suivi d'une écriture ; ne pas signaler requête multi-conditions avec propriétaire, gestionnaire lié (`request.user.x.get`), route publique | `idor_vuln.py` 7/7, `idor_safe.py` 0 alerte ; règle restée « expérimentale » | M |

**Sortie de phase :** `pytest tests/test_user_corpus.py` : 6 réussis.

## Phase 1 : mesurer honnêtement

| # | Tâche | Critère de réussite | Taille |
|---|---|---|---|
| 1.1 | **Banc d'essai caché** : 30 cas vulnérables et 30 cas sûrs que personne n'utilise pour développer (dossier à part, jamais montré en exemple) | Script `make bench-hidden` qui sort rappel et fausses alertes par famille | M |
| 1.2 | **Générateur de variantes** : à partir d'un cas, produire des variantes automatiques (alias d'import, variable intermédiaire, f-string, fonction d'aide, classe) | Chaque règle testée sur ≥ 5 variantes ; rapport des variantes manquées | M |
| 1.3 | **Seuils dans le CI** : échec si rappel < seuil ou fausses alertes > seuil sur le banc caché, VulPy et PyGoat ; échec si une alerte grave apparaît sur Flask/requests (hors tests) | Le CI échoue volontairement sur une règle cassée (test de la porte) | S |

**Sortie de phase :** un tableau « rappel / précision par famille » généré automatiquement et publié dans le README.

## Phase 2 : gagner la confiance de l'utilisateur

| # | Tâche | Critère de réussite | Taille |
|---|---|---|---|
| 2.1 | **Chemin de la donnée** dans chaque alerte (source → étapes → puits) en texte, JSON et SARIF | Exemple : `request.args["url"]` → `url` → `requests.get(url)` affiché ; test sur 10 cas | M |
| 2.2 | **Niveau de confiance** (élevé / moyen / faible) par alerte ; `--min-confidence` | Les alertes expérimentales ne sont jamais « élevé » ; filtrage testé | S |
| 2.3 | **Ignorer** : commentaire `# cedjscan: ignore[RÈGLE] raison` (raison obligatoire) et fichier `cedjscan.toml` (règles, dossiers exclus, seuils) | Dossiers de tests exclus par défaut ; ignorer une ligne supprime exactement une alerte ; une raison manquante est refusée | M |
| 2.4 | **Corrections proposées automatiquement** pour les cas simples : `yaml.safe_load`, `verify=True`, requêtes paramétrées, `secure/httponly` | `--fix` en mode « aperçu » par défaut (diff), application seulement avec `--apply` ; tests de non-régression sur le code corrigé | L |

## Phase 3 : se différencier

| # | Tâche | Critère de réussite | Taille |
|---|---|---|---|
| 3.1 | **SQL Postgres / Supabase** : table sans RLS, politique `using (true)`, `SECURITY DEFINER` sans `search_path`, droits donnés à `anon`/`public`, fonction exposée | Fichiers SQL analysés ; 8 cas vulnérables / 8 sûrs ; vérifié sur les migrations de CedjVendo (aucune fausse alerte sur ses 8 tables) | L |
| 3.2 | **Android / Flutter** : `allowBackup`, composants `exported` sans permission, trafic non chiffré, schéma de lien personnalisé, secrets dans `SharedPreferences` | `AndroidManifest.xml` et `.dart` analysés ; 6 cas / 6 sûrs | L |
| 3.3 | **Secrets** : jetons de bot Telegram, clés Stripe/AWS/GitHub/JWT, avec entropie et liste d'exemples à ignorer ; analyse aussi de l'historique Git (option) | Précision ≥ 95 % sur un corpus de 40 chaînes réelles et 40 factices | M |
| 3.4 | **Audit des dépendances intégré** (sans `pip-audit` externe), base publique de vulnérabilités, cache hors ligne | Fonctionne hors ligne avec le cache ; avertissement clair si la base est périmée ; test sur `flask==0.12.2` | L |

## Phase 4 : vitesse et passage à l'échelle

| # | Tâche | Critère de réussite | Taille |
|---|---|---|---|
| 4.1 | **Cache par empreinte** de fichier et de ses dépendances de résumé | Deuxième analyse d'un projet inchangé < 10 % du temps de la première | M |
| 4.2 | **Analyse parallèle** par fichier (processus), ordre de sortie déterministe | Gain ≥ 2× sur 4 cœurs ; sortie identique à la version séquentielle | M |
| 4.3 | **Mode incrémental** : `--changed-since <git-ref>` | Analyse seulement des fichiers modifiés et de leurs dépendants ; test sur un dépôt temporaire | M |
| 4.4 | **Banc de performance** dans le CI | 100 000 lignes < 30 s ; alerte si +20 % | S |

## Phase 5 : architecture et solidité

| # | Tâche | Critère de réussite | Taille |
|---|---|---|---|
| 5.1 | **Règles pilotées par des données** (YAML) : sources, puits et assainisseurs par framework (Django, Flask, FastAPI, aiohttp) | Ajouter un puits ou un assainisseur sans toucher au moteur ; 3 familles déjà migrées, résultats identiques | L |
| 5.2 | **Fuzzing** (Hypothesis ou équivalent) | 10 000 entrées aléatoires et pathologiques sans plantage ni blocage > 5 s | M |
| 5.3 | **Qualité** : `ruff` et `mypy` dans le CI, complexité d'une fonction ≤ 15 | 0 erreur ; aucune fonction > 100 lignes | M |
| 5.4 | **Documents du projet** : `SECURITY.md` (signalement de faille), `CONTRIBUTING.md`, `CHANGELOG.md` à jour, section « limites » du README | Fichiers présents ; chaque règle documentée avec statut et chiffres du banc | S |

## Phase 6 : distribution

| # | Tâche | Critère de réussite | Taille |
|---|---|---|---|
| 6.1 | **Action GitHub** prête à l'emploi et hook `pre-commit` | Exemple fonctionnel dans un dépôt de test ; échec du build sur alerte ≥ seuil | M |
| 6.2 | **Commentaires automatiques** sur les demandes de fusion (alertes nouvelles seulement) | Utilise `--baseline` ; aucun doublon à chaque nouveau commit | M |
| 6.3 | **Publication PyPI** sur le nom libre `cedjscan`, avec publication de confiance (sans mot de passe) | Installation `pip install cedjscan` dans un environnement vierge ; commande `cedjscan --version` | S |
| 6.4 | **Rapport client en PDF** : résumé en langage simple, risque par famille, corrections expliquées, annexes techniques | PDF de 3 pages maximum pour un projet de test ; relu par un non-développeur | M |

---

## Définition de « terminé » pour une phase

1. Tous les critères de la phase sont atteints et prouvés par des tests ou des mesures.
2. `CHANGELOG.md` et le tableau du README sont à jour.
3. `PROGRESS.md` indique la phase suivante et les risques restants.
4. Un résumé en 5 lignes : fait, fichiers modifiés, tests et chiffres, hypothèses, reste à faire.

## Hors périmètre pour l'instant

Langages autres que Python, Dart et SQL ; analyse dynamique (exécution du code) ; tableau de bord multi-utilisateurs en ligne.
