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
- Extraction de familles de règles dans `config_rules.py`, `template_rules.py`, `settings_rules.py` et `upload_rules.py`.
- Couverture CI configurée avec `pytest-cov` et seuil bloquant de 95 % ; mesure précédente : 95,05 % (2 804 / 2 950 instructions) sur Python 3.10 à 3.14.
- Dernière validation enregistrée avant ce lot : tests verts sur Python 3.10 à 3.14, corpus synthétique 13 TP / 0 FP / 0 FN, auto-analyse propre et benchmarks de référence réussis.

## En cours
- Tâche 6 : découpage progressif de `scanner.py`. Les familles configuration, templates, paramètres/secrets, téléversements et analyse de taint (entrées de requête / SQL dynamique) sont isolées dans des modules dédiés.
- Le lot d'extraction de `taint_analysis.py` doit encore passer les tests, l'auto-analyse et les benchmarks avant d'être considéré comme validé.
- La précision sur applications réelles reste à mesurer ; les résultats du corpus synthétique ne prouvent pas l'absence de faux positifs en production.

## Reste à faire
- Valider l'extraction de l'analyse de taint sur Python 3.10 à 3.14 et corriger tout échec.
- Continuer le découpage de `scanner.py` par familles cohérentes, sans modifier les résultats.
- Étendre les mesures de précision sur des applications réelles avec revue manuelle des constats.
- Préparer la commercialisation après stabilisation du moteur, de la documentation, du packaging et des rapports.

## SUITE
1. Exécuter la matrice pytest / couverture sur Python 3.10–3.14.
2. Exécuter l'auto-analyse, le corpus labellisé, le scan Flask de 83 fichiers et les benchmarks existants.
3. Corriger tout échec avant un nouveau lot.
4. Poursuivre l'extraction d'une famille cohérente de `scanner.py`.
