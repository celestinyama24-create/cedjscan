# PROGRESS.md

Dernière mise à jour : 2026-12-26

## Fait
- Inventaire et audit initial du moteur, des tests, de la CI et du packaging.
- Nom public du projet unifié en CEDJSCAN ; dépôt GitHub `celestinyama24-create/cedjscan`.
- PR #183 : règle expérimentale DATA-001 intégrée.
- PR #184 : correction du marquage DATA-001 après réaffectation.
- Tâche 1 : isolation par fichier pour `RecursionError`, `MemoryError`, erreurs de lecture et fichiers mal formés ; émission de `PARSE-001` sans perdre les résultats des autres fichiers.
- Tâche 2 : REDIR-001 reconnaît `url_has_allowed_host_and_scheme` et les comparaisons de hostname/netloc avec allowlist explicite ; le contrôle du seul netloc reste signalé.
- Tâche 3 : COOKIE-001 couvre explicitement `HttpResponse.set_cookie()` de Django.
- Tâche 4 : IDOR-001 détecte les suppressions ORM `filter_by(...).delete()` et les récupérations `get_or_404` ; les filtres propriétaires cumulés et routes explicitement publiques ne sont pas signalés.
- Corpus labellisé : 5 cas IDOR vulnérables / 6 sûrs ; 2 vulnérables / 2 sûrs pour REDIR-001 et COOKIE-001.
- Test de performance : analyse de 83 fichiers Flask en moins de 10 secondes.
- Tâche 5 : paquet et dossier canoniques `cedjscan/`, commande `cedjscan`, compatibilité `secuscan` conservée ; migration sûre des rapports et historiques.
- Extraction des familles configuration, templates, paramètres/secrets, téléversements et analyse de taint (entrées de requête / SQL dynamique) dans des modules dédiés.
- Couverture CI configurée avec `pytest-cov` et seuil bloquant de 95 %.
- Validation du lot `taint_analysis.py` (PR #191) : 682 tests réussis sur Python 3.10, 3.11, 3.12, 3.13 et 3.14 ; couverture 95,03 % (2 808 / 2 955 instructions), seuil de 95 % respecté.
- Sur le même lot : corpus synthétique 13 TP / 0 FP / 0 FN ; scan des applications propres réussi ; benchmark contrôle d'accès réussi ; test de performance Flask 83 fichiers réussi.

## En cours
- Tâche 6 : découpage progressif de `scanner.py`. La refactorisation est validée jusqu'à l'extraction de `taint_analysis.py), mais le découpage du moteur n'est pas terminé.
- La précision sur applications réelles reste à mesurer avec une revue manuelle des constats ; les résultats du corpus synthétique ne prouvent pas l'absence de faux positifs en production.

## Reste à faire
- Valider l'extraction en cours de `class_analysis.py` sur Python 3.10–3.14 avant de la considérer comme terminée.
- Continuer le découpage de `scanner.py` par familles cohérentes, sans modifier les résultats.
- Étendre les mesures de précision sur des applications réelles avec revue manuelle des constats.
- Finaliser la documentation utilisateur, les scénarios d'installation et la préparation des distributions.
- Préparer la commercialisation après stabilisation du moteur, de la documentation, du packaging et des rapports.

## SUITE
1. Valider l'extraction de `class_analysis.py` : pytest et couverture ≥95 % sur Python 3.10–3.14, auto-analyse, corpus labellisé, scan Flask 83 fichiers et benchmarks existants.
2. Corriger tout échec avant de poursuivre.
3. Revoir les constats sur des projets réels pour mesurer les faux positifs et les limites de couverture.
