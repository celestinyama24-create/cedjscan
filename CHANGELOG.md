# Changelog

Toutes les modifications notables de CEDJSCAN sont consignées ici.

## [Unreleased]
- Revue source Flask Microblog (snapshot épinglé) : injection de commande CLI, redirection et accès au graphe social évalués ; piste de faux négatif sur la clé de repli `SECRET_KEY` et limite des appels ORM chaînés documentées. Aucun changement de règle.
- Revue source des quatre autres constats FastAPI : clé JWT de laboratoire codée en dur, digest MD5, injection SQL par interpolation et désactivation de la vérification JWT ; limites des correctifs associés documentées. Les dix constats du rapport ont été examinés sans modifier les règles.
- PR #216 : revue manuelle des six candidats IDOR/SSRF FastAPI documentée ; validation CI verte (693 tests, 95,08 % de couverture, scans propres sans constat, corpus de contrôle d'accès 13 TP / 0 FP / 0 FN / 13 TN). Aucun changement des règles.
- Revue manuelle approfondie du snapshot FastAPI épinglé : A01 « secure » reste vulnérable car l'identité vient d'un en-tête contrôlé par le client ; A02 distingue l'exposition de mots de passe de la lecture de profil ; SSRF « secure » conserve un risque de DNS rebinding. Aucun changement des règles.
- Ajout d'un guide d'installation utilisateur pour les distributions wheel, avec procédures Windows/macOS/Linux, extras, vérification, confidentialité et désinstallation.
- Ajout d'une checklist de préparation commerciale et d'un workflow lançable manuellement ou sur tags `v*` qui construit wheel/sdist, vérifie les métadonnées, teste l'installation isolée et génère SHA-256 sans publier automatiquement.
- Clarification du README : l'installation éditable est réservée au développement ; les utilisateurs finaux suivent le guide de distribution.
- PR #214 fusionnée : extraction du pipeline fichier/projet dans `scan_pipeline.py`, wrappers de compatibilité conservés dans `scanner.py` ; test ciblé de résolution des méthodes et de propagation du taint par arguments nommés.
- Validation finale PR #214 : 693 tests réussis sur Python 3.10, 3.11, 3.12, 3.13 et 3.14 ; couverture 95,08 % (2 860 / 3 008 instructions) sur chaque version ; corpus labellisé, scans propres et benchmark contrôle d'accès réussis.
- Le test ciblé de résolution du propriétaire de méthode et de propagation du taint par arguments nommés des constructeurs passe dans toute la matrice CI.
- Extraction de l'orchestration des analyses par fichier et par projet dans `scan_pipeline.py` ; les fonctions historiques de `scanner.py` restent disponibles comme wrappers.
- Validation PR #213 : 691 tests réussis sur Python 3.10–3.14, couverture 95,06 %, benchmark contrôle d'accès et scans propres réussis.
- Extraction du répartiteur AST `visit_Call` dans `call_rules.py` ; le visiteur principal conserve la composition du mixin sans changement volontaire des détections.
- Validation PR #212 : 690 tests réussis sur Python 3.10–3.14, couverture 95,06 % (2 845 / 2 993 instructions), benchmark contrôle d'accès et scans propres réussis.
- Extraction des helpers transversaux du visiteur AST dans `visitor_support.py` ; composition par `_Visitor` sans modification volontaire des règles.
- Validation PR #211 : 689 tests réussis sur Python 3.10–3.14, couverture 95,05 % (2 841 / 2 989 instructions), scans propres et fixtures de contrôle d'accès réussis.
- Extraction des modèles de résultats `Finding` et `ScanResult` dans `result_models.py` ; `scanner.py` conserve leur réexport pour préserver les imports historiques.
- Extension de `function_analysis.py` : orchestration des imports, détection des modèles Pydantic et résumés des paramètres/retours des fonctions.
- Validation : 688 tests réussis sur Python 3.10–3.14, couverture 95,05 % (2 840 / 2 988 instructions), corpus labellisé, scans propres et benchmark contrôle d'accès réussis.
- Extraction du suivi des affectations, des alias d'objets, des états de taint et des conteneurs SQL dans `assignment_analysis.py`.
- Validation : 688 tests réussis sur Python 3.10–3.14, couverture 95,08 % (2 840 / 2 987 instructions), corpus labellisé, scans propres et benchmark contrôle d'accès réussis.
- Extraction de l'analyse des branches `if`, de la fusion conservative des états et du contrôle du MIME client dans `control_flow_analysis.py`.
- Validation : 687 tests réussis sur Python 3.10–3.14, couverture 95,07 % (2 833 / 2 980 instructions), corpus labellisé, scans propres et benchmark contrôle d'accès réussis.
- Extraction de la résolution des imports, des alias et de l'identification des clients HTTP dans `import_analysis.py`.
- Validation : 686 tests réussis sur Python 3.10–3.14, couverture 95,06 % (2 828 / 2 975 instructions), corpus labellisé, scans propres et benchmark contrôle d'accès réussis.
- Extraction de la reconnaissance des chemins `pathlib.Path` et de la détection des chemins de fichiers contrôlés par les requêtes dans `path_analysis.py`.
- Validation : 685 tests réussis sur Python 3.10–3.14, couverture 95,05 % (2 824 / 2 971 instructions) ; scans des applications propres et fixtures de contrôle d'accès réussis.
- Extraction de l'isolation des portées de fonctions, du contexte des gestionnaires de routes et de la détection du décorateur CSRF dans `function_analysis.py`.
- Validation de cette extraction : 684 tests réussis sur Python 3.10–3.14, couverture 95,04 % (2 819 / 2 966 instructions), corpus synthétique 13 TP / 0 FP / 0 FN, scan des applications propres et benchmark contrôle d'accès réussis.
- Extraction du calcul de MRO, de l'analyse des classes et de la propagation du contexte des instances dans `class_analysis.py`, afin de réduire la responsabilité de `scanner.py`.
- Validation de cette extraction : 683 tests réussis sur Python 3.10–3.14, couverture 95,03 % (2 813 / 2 960 instructions), corpus synthétique 13 TP / 0 FP / 0 FN, scan des applications propres et benchmark contrôle d'accès réussis.
- Extraction des helpers de propagation de taint des entrées de requête et du SQL dynamique dans `taint_analysis.py`, avec conservation des méthodes et de l'helper historique via le visiteur.
- Validation de cette extraction : 682 tests réussis sur Python 3.10–3.14, couverture 95,03 % (2 808 / 2 955 instructions), corpus synthétique 13 TP / 0 FP / 0 FN, scan des applications propres et benchmark contrôle d'accès réussis.
- Le moteur isole les erreurs de lecture, de syntaxe et de ressources par fichier et émet `PARSE-001` sans interrompre l'analyse du reste du projet.
- REDIR-001 reconnaît les validations Django par `url_has_allowed_host_and_scheme` et les vérifications explicites d'hôte contre une allowlist ; le contrôle du seul `netloc` n'est pas considéré comme suffisant.
- COOKIE-001 est couvert par des cas explicites de cookies de session créés avec `django.http.HttpResponse.set_cookie()`.
- IDOR-001 détecte les mutations ORM `filter_by(...).delete()` et conserve les suppressions filtrées par le propriétaire ; les routes publiques ne sont ignorées que lorsqu'elles portent un marqueur explicite.
- Le corpus labellisé contient cinq cas IDOR vulnérables et six cas sûrs, ainsi que deux cas vulnérables et deux cas sûrs pour REDIR-001 et COOKIE-001.
- Ajout de tests pour 30 000 éléments Python et pour le budget de performance de 83 fichiers sous 10 secondes.
- Le paquet canonique et le dossier source sont désormais `cedjscan/` ; les wrappers `secuscan` et l'ancien exécutable restent compatibles.
- Les nouveaux rapports utilisent `"tool": "cedjscan"` ; le schéma accepte aussi l'identifiant historique `secuscan`.
- Les historiques sont stockés sous `~/.cedjscan/history` ; un ancien dossier `~/.secuscan/history` est automatiquement réutilisé s'il est présent et qu'aucun dossier canonique n'existe.
- Extraction des règles de configuration, de templates, de paramètres/secrets et de téléversements dans `config_rules.py`, `template_rules.py`, `settings_rules.py` et `upload_rules.py`.
- Ajout de `pytest-cov` à la CI ; couverture de 95,05 % (2 804 / 2 950 instructions) confirmée avant l'extraction de taint, avec un seuil minimal bloquant de 95 % pour le paquet canonique `cedjscan`.
- Validation de la migration de paquet : corpus synthétique 13 TP / 0 FP / 0 FN ; benchmarks d'accès, d'applications propres et de projets publics réussis.
