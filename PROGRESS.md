# PROGRESS.md

Dernière mise à jour : 2026-12-26

## Fait
- Inventaire et audit initial du moteur, des tests, de la CI et du packaging.
- Nom public du projet unifié en CEDJSCAN ; dépôt GitHub `celestinyama24-create/cedjscan`.
- PR #183 : règle expérimentale DATA-001 intégrée.
- PR #184 : correction du marquage DATA-001 après réaffectation ; huit contrôles GitHub réussis.
- Tâche 1 : isolation par fichier pour `RecursionError`, `MemoryError`, erreurs de lecture et fichiers mal formés ; suppression des constats partiels et émission de `PARSE-001`. Tests dédiés pour les deux exceptions, les fichiers illisibles et un fichier Python de 30 000 éléments.
- Tâche 2 : REDIR-001 reconnaît `url_has_allowed_host_and_scheme` et les comparaisons de hostname/netloc avec une allowlist explicite ; le contrôle du seul netloc reste signalé.
- Tâche 3 : comportement COOKIE-001 confirmé sur `HttpResponse.set_cookie()` Django, avec tests et fixtures vulnérables/sûres.
- Tâche 4 : IDOR-001 détecte les suppressions ORM `filter_by(...).delete()` et les récupérations `get_or_404` ; filtres propriétaires cumulés et routes explicitement publiques non signalés.
- Corpus labellisé : 5 cas IDOR vulnérables / 6 sûrs ; 2 vulnérables / 2 sûrs pour REDIR-001 et COOKIE-001.
- Test de performance ajouté pour 83 fichiers Python en moins de 10 secondes.
- Validation des tâches 1–4 : 670 tests réussis sur Python 3.10 à 3.14 ; corpus labellisé = 13 TP, 0 FP, 0 FN ; benchmark contrôle d'accès (40 tests), scan propre et benchmark de projets publics réussis.
- Tâche 5 : paquet et dossier canoniques `cedjscan/`, commande `cedjscan`, namespace et commande `secuscan` conservés en compatibilité ; historique migré avec réutilisation sûre de l'ancien dossier ; rapports historiques et nouveaux rapports acceptés.
- Validation de la migration : 676 tests réussis sur Python 3.10 à 3.14 ; corpus 13 TP / 0 FP / 0 FN ; auto-scan propre, benchmark contrôle d'accès et benchmark public réussis.
- Fichiers de pilotage `REGLES.md`, `PROGRESS.md` et `CHANGELOG.md` ajoutés.

## En cours
- Tâche 6 : extraction de familles de règles hors de `scanner.py`. Les règles de configuration, templates, paramètres/secrets et téléversements sont désormais isolées dans `config_rules.py`, `template_rules.py`, `settings_rules.py` et `upload_rules.py` ; la validation de non-régression est en cours.
- Couverture mesurée à 95,05 % sur Python 3.14 (2 804 lignes couvertes sur 2 950 instructions) ; seuil CI `fail_under = 95` activé, validation de toute la matrice en cours.

## Reste à faire
- Valider l'extraction de configuration et templates par pytest, auto-analyse, corpus et benchmarks.
- Continuer le découpage de `scanner.py` par famille sans modifier les résultats.
- Ajouter/activer la mesure de couverture dans la CI et atteindre au moins 95 %.
- Déclarer le projet terminé uniquement avec tests verts, couverture ≥ 95 %, auto-analyse propre et changelog à jour.

## SUITE
1. Valider les modules `config_rules.py`, `template_rules.py`, `settings_rules.py` et `upload_rules.py` sur Python 3.10–3.14.
2. Corriger tout échec de tests, d'auto-analyse ou de benchmark avant la suite.
3. Extraire une autre famille cohérente de `scanner.py` vers un module dédié.
4. Lire la première mesure `pytest-cov`, ajouter des tests ciblés pour les lignes non couvertes et atteindre ≥ 95 %.
5. Lancer pytest, auto-analyse, corpus, scan Flask 83 fichiers et benchmarks publics.
