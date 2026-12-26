# PROGRESS.md

Dernière mise à jour : 2026-12-26

## Fait
- Revue source complémentaire des quatre autres constats FastAPI : SEC-001 correspond à une clé JWT de laboratoire codée en dur ; CRYPTO-001 à un digest MD5 (avec stockage en clair également visible, non couvert par cette règle) ; SQLI-001 et JWT-001 sont des positifs forts avec des contre-exemples corrigés dans les modules associés. Les dix constats du rapport FastAPI ont maintenant été examinés au niveau source ; aucune règle n'a été modifiée.
- PR #216 fusionnée : revue source approfondie des six candidats IDOR/SSRF du snapshot FastAPI ; la CI a confirmé 693 tests réussis, couverture 95,08 % sur Python 3.12, scans propres à 0 constat sur les exemples Flask/Django et benchmark contrôle d'accès à 13 TP / 0 FP / 0 FN / 13 TN. La revue reste qualitative et ne constitue pas une mesure de précision en production.
- Revue source approfondie du benchmark FastAPI épinglé (commit `20cbeab3e0f80bec66f11f843350bc77369a482b`) : 3 positifs forts parmi les 6 candidats IDOR/SSRF inspectés, un A01 dit « secure » reste positif car l'identité provient d'un en-tête contrôlé par le client, A02 « secure » reste probablement bénin mais dépend de la politique de profil public, et SSRF « secure » conserve un risque DNS rebinding. Limites consignées sans modifier les règles.
- PR #215 fusionnée : guide d'installation des wheels pour Windows/macOS/Linux, checklist de livraison et workflow de construction des distributions (wheel + sdist), contrôle Twine, installation isolée, smoke tests des commandes historiques/canoniques et génération SHA-256. Aucun changement des règles de détection ni de la licence.
- Validation PR #215 : 693 tests réussis sur Python 3.10 à 3.14, couverture 95,08 % (2 860 / 3 008 instructions) sur chaque version ; construction wheel/sdist réussie, corpus labellisé, scans propres et benchmark contrôle d'accès réussis.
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
- Tâche 6 : découpage du moteur achevé par extractions successives des familles de règles, des helpers transversaux, des modèles de résultats, du répartiteur AST et du pipeline de scan ; `scanner.py` est désormais le point de composition du visiteur et conserve les wrappers publics historiques.
- PR #214 fusionnée après validation : 693 tests réussis sur chacune des versions Python 3.10 à 3.14 ; couverture 95,08 % (2 860 / 3 008 instructions), scans propres, corpus labellisé et benchmark de contrôle d'accès réussis.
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
- Le workflow de release peut être lancé manuellement ou sur tag `v*` ; la validation manuelle du workflow lui-même (installation réelle du wheel dans un environnement propre et génération des artefacts) reste à déclencher depuis GitHub Actions.
- La revue manuelle source du benchmark public est approfondie, mais la précision globale sur applications réelles reste à mesurer ; les résultats du corpus synthétique ne prouvent pas l'absence de faux positifs en production.

## Reste à faire
- Tester le workflow de release avec un tag de préversion contrôlé, sans publication publique.
- Étendre les mesures de précision sur des applications réelles avec revue manuelle des constats.
- Établir les conditions écrites de licence commerciale, de support, de mises à jour et de responsabilité avant toute remise à un client.
- Préparer une première livraison client après validation technique, documentaire et contractuelle.

## SUITE
1. Déclencher manuellement `Release artifacts` depuis GitHub Actions sur la branche principale et vérifier le wheel installé, le sdist et les empreintes SHA-256.
2. Tester le workflow de release sur un tag de préversion contrôlé sans publication publique.
3. Continuer la revue manuelle de projets réels et consigner les limites observées.
4. Préparer les conditions contractuelles de distribution commerciale avant toute remise à un client.
