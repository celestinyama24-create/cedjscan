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
- Extraction des familles configuration, templates, paramètres/secrets, téléversements, analyse de taint, classes/instances, gestion des portées et résumés de fonctions/modules, analyse des chemins de fichiers et résolution des imports/clients HTTP, analyse du flux de contrôle et suivi des affectations dans des modules dédiés.
- Validation de l'extraction `path_analysis.py` (PR #198) : 685 tests réussis sur Python 3.10 à 3.14 ; couverture 95,05 % (2 824 / 2 971 instructions), seuil de 95 % respecté.
- Validation de l'extraction `import_analysis.py` (PR #201) : 686 tests réussis sur Python 3.10 à 3.14 ; couverture 95,06 % (2 828 / 2 975 instructions), seuil de 95 % respecté.
- Validation de l'extraction `control_flow_analysis.py` (PR #204) : 687 tests réussis sur Python 3.10 à 3.14 ; couverture 95,07 % (2 833 / 2 980 instructions), seuil de 95 % respecté.
- Validation de l'extraction `assignment_analysis.py` (PR #207) : 688 tests réussis sur Python 3.10 à 3.14 ; couverture 95,08 % (2 840 / 2 987 instructions), seuil de 95 % respecté.
- Validation de l'extension de `function_analysis.py` (PR #209) : 688 tests réussis sur Python 3.10 à 3.14 ; couverture 95,05 % (2 840 / 2 988 instructions), seuil de 95 % respecté.
- Sur ce lot : corpus labellisé, scans des applications propres et fixtures de contrôle d'accès réussis ; les résumés inter-fonctions et Pydantic sont conservés.
- Sur ce lot : corpus labellisé, scans des applications propres et fixtures de contrôle d'accès réussis ; aucun changement volontaire des règles.
- Sur ce lot : corpus labellisé, scans des applications propres et fixtures de contrôle d'accès réussis ; logique de fusion des branches conservée.
- Sur ce lot : corpus labellisé, scans des applications propres et fixtures de contrôle d'accès réussis ; aucun changement volontaire des règles SSRF.
- Couverture CI configurée avec `pytest-cov` et seuil bloquant de 95 %.
- Validation du lot `taint_analysis.py` (PR #191) : 682 tests réussis sur Python 3.10, 3.11, 3.12, 3.13 et 3.14 ; couverture 95,03 % (2 808 / 2 955 instructions), seuil de 95 % respecté.
- Sur le même lot : corpus synthétique 13 TP / 0 FP / 0 FN ; scan des applications propres réussi ; benchmark contrôle d'accès réussi ; test de performance Flask 83 fichiers réussi.
- Validation de l'extraction `class_analysis.py` (PR #193) : 683 tests réussis sur Python 3.10 à 3.14 ; couverture 95,03 % (2 813 / 2 960 instructions), seuil de 95 % respecté.
- Validation de l'extraction `function_analysis.py` (PR #195) : 684 tests réussis sur Python 3.10 à 3.14 ; couverture 95,04 % (2 819 / 2 966 instructions), seuil de 95 % respecté.
- Sur ce lot : corpus synthétique 13 TP / 0 FP / 0 FN ; scan des applications propres et benchmark contrôle d'accès réussis ; test Flask 83 fichiers réussi.

## En cours
- Extraction de l'orchestration des analyses fichier/projet vers `scan_pipeline.py` (PR #214), avec conservation des fonctions publiques dans `scanner.py` comme wrappers de compatibilité. Premier passage CI : 692 tests réussis, mais couverture 94,61 % (seuil 95 % non atteint) ; ajout d'un test ciblé sur les chemins de résolution des constructeurs et arguments nommés, validation en attente.
- Extraction du répartiteur AST `visit_Call` dans `call_rules.py` (PR #213) : 691 tests réussis sur Python 3.10–3.14, couverture 95,06 %, benchmark de contrôle d'accès et scans propres réussis.
- Extraction des helpers transversaux du visiteur AST dans `visitor_support.py` (PR #212) : 690 tests réussis sur Python 3.10–3.14, couverture 95,06 % (2 845 / 2 993 instructions), corpus labellisé, benchmark de contrôle d'accès et scans propres réussis.
- Extraction des modèles de résultats `Finding` et `ScanResult` vers `result_models.py`, avec réexport depuis `scanner.py` pour préserver la compatibilité des imports. PR #211 validée : 689 tests sur Python 3.10–3.14, couverture 95,05 %, scans propres et fixtures de contrôle d'accès réussis.
- Extension de `function_analysis.py` avec l'orchestration des imports, la détection des modèles Pydantic et les résumés de paramètres/retours ; validation CI en attente.
- Tâche 6 : découpage progressif de `scanner.py`. La refactorisation est validée jusqu'aux modules `taint_analysis.py`, `class_analysis.py`, `function_analysis.py`, `path_analysis.py`, `import_analysis.py`, `control_flow_analysis.py` et `assignment_analysis.py`, avec l'orchestration des résumés de module dans `function_analysis.py`, mais le découpage du moteur n'est pas terminé.
- La précision sur applications réelles reste à mesurer avec une revue manuelle des constats ; les résultats du corpus synthétique ne prouvent pas l'absence de faux positifs en production.

## Reste à faire
- Continuer le découpage de `scanner.py` par familles cohérentes, sans modifier les résultats.
- Étendre les mesures de précision sur des applications réelles avec revue manuelle des constats.
- Finaliser la documentation utilisateur, les scénarios d'installation et la préparation des distributions.
- Préparer la commercialisation après stabilisation du moteur, de la documentation, du packaging et des rapports.

## SUITE
1. Relancer et valider la PR #214 après le test ciblé de couverture ; ne pas fusionner tant que les cinq versions Python, la couverture ≥95 %, les scans propres et les benchmarks ne sont pas verts.
2. Ajouter les tests de délégation/composition nécessaires.
3. Après chaque lot : pytest et couverture ≥95 % sur Python 3.10–3.14, auto-analyse, corpus labellisé, scan Flask 83 fichiers et benchmarks.
4. Mesurer les faux positifs et les limites de couverture sur des applications réelles.
