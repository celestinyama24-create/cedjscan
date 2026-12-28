# PROGRESS.md

Dernière mise à jour : 2026-12-27

## Fait
- Revue source Django Blog Zinnia documentée (`Fantomas42/django-blog-zinnia`, snapshot `881101a9d1d455b2fc581d6f4ae0947cdd8126c6`) : candidat SSRF Pingback XML-RPC dans `pingback_ping(source, target)`, avec transmission directe de `source` à `urlopen()` sans validation visible. Le 2026-12-28, un test minimal confirme que `urllib.request.urlopen()` atteint un serveur éphémère lié uniquement à `127.0.0.1` (HTTP 200). Cela ne teste pas l'application Django complète. L'inspection du taint CEDJSCAN suggère un faux négatif possible pour les paramètres XML-RPC ; aucun scan de Zinnia n'a été exécuté et aucune règle n'a été modifiée.
- Validation du déclenchement de release par tag de préversion : tag distant `v0.1.1rc1` pointant vers le commit `e5d56c9a8f3979ede774f5a58efadc237f10f814`.
- Workflow GitHub Actions `Release artifacts` exécuté automatiquement sur l'événement push du tag (run #3, ID `52147772199`) : succès. Vérifications du tag/version, construction wheel + sdist, installation en environnement propre, génération SHA-256 et téléversement des artefacts toutes réussies.
- Artefact `cedjscan-e5d56c9a8f3979ede774f5a58efadc237f10f814` téléversé (ID `17991561707`, 240 035 octets), disponible jusqu'au 2027-03-27. Aucune publication PyPI ni GitHub Release publique.
- Validation runtime SSRF documentée : dans un laboratoire local isolé, le contrôle DNS a reçu `8.8.8.8`, puis HTTPX a résolu indépendamment le même hôte vers `127.0.0.1` et atteint uniquement un serveur éphémère de loopback (HTTP 200). Le décalage DNS est reproduit pour le motif exact de `gabryelvs/owasp-security-lab` ; aucune cible externe n'a été contactée.
- Tentative de validation navigateur REDIR-001 documentée : Chromium a bloqué la navigation locale avec `net::ERR_BLOCKED_BY_ADMINISTRATOR` avant la requête ; résultat non concluant, aucune exploitabilité confirmée.
- PR #222 fusionnée : correction des chemins SHA-256 dans l'archive de release. Workflow manuel `Release artifacts` validé sur `main` (run #2, commit `d70bd66cff16585fd1e63ee8d096eb06aa4d21b8`) : construction wheel/sdist, installation isolée et téléversement réussis ; archive téléchargée et `sha256sum -c SHA256SUMS.txt` confirme les deux distributions (`OK`). Aucune publication publique.
- Extension IDOR-001 des alias ORM locaux validée par PR #221 : suivi conservateur de requêtes `filter_by`/`filter` réparties sur plusieurs variables, avec filtres propriétaires authentifiés préservés. CI verte sur Python 3.10–3.14 : 715 tests réussis, couverture 95,33 % sur Python 3.12, corpus synthétique 100 % précision/rappel sur les cas étiquetés, 46 tests de contrôle d'accès réussis et scans Flask/Django propres.
- PR #219 fusionnée (commit `4072042aaefad5e549ad5404da93969370f9e4b2`) : SEC-001 détecte désormais les valeurs littérales de secours via `os.getenv`, `os.environ.get` et `or`. CI verte sur Python 3.10–3.14 : 705 tests réussis, couverture 95,12 % sur Python 3.12, corpus labellisé à 100 % de précision/rappel sur ses cas synthétiques, scans propres et benchmark contrôle d'accès réussi.
- PR #218 fusionnée : revue source Flask Microblog documentée ; CI verte sur Python 3.10–3.14, construction des distributions, corpus labellisé, scans Flask/Django propres et benchmark de contrôle d'accès réussis.
- Revue source Flask Microblog (snapshot `a975ef64864354867c88e0ed3a17ba7d17dca752`) : injection de commande CLI forte, redirection à valider en navigateur, deux alertes IDOR dépendantes de la politique du graphe social ; piste de faux négatif sur la clé `SECRET_KEY` de repli dans `config.py` et limite des appels ORM chaînés documentées. Aucune règle modifiée lors de cette revue.
- PR #217 fusionnée : revue source des dix constats FastAPI achevée ; CI verte sur Python 3.10–3.14, scan Flask/Django propre et benchmark contrôle d'accès réussi.
- Revue source complémentaire des quatre autres constats FastAPI : SEC-001 correspond à une clé JWT de laboratoire codée en dur ; CRYPTO-001 à un digest MD5 (avec stockage en clair également visible, non couvert par cette règle) ; SQLI-001 et JWT-001 sont des positifs forts avec des contre-exemples corrigés dans les modules associés. Les dix constats du rapport FastAPI ont maintenant été examinés au niveau source ; aucune règle n'a été modifiée.
- PR #216 fusionnée : revue source approfondie des six candidats IDOR/SSRF du snapshot FastAPI ; CI confirmée : 693 tests réussis, couverture 95,08 % sur Python 3.12, scans propres à 0 constat sur les exemples Flask/Django et benchmark contrôle d'accès à 13 TP / 0 FP / 0 FN / 13 TN. La revue reste qualitative et ne constitue pas une mesure de précision en production.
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
- Validation des extractions `path_analysis.py`, `import_analysis.py`, `control_flow_analysis.py`, `assignment_analysis.py`, `function_analysis.py`, `class_analysis.py` et `taint_analysis.py` : seuil de couverture de 95 % maintenu ; détails historiques conservés dans le changelog.

## En cours
- Candidat SSRF XML-RPC de Django Blog Zinnia : comportement de `urlopen()` vers loopback reproduit dans un laboratoire minimal, mais application complète non testée. Faux négatif CEDJSCAN plausible d'après l'inspection statique du taint XML-RPC ; exécution réelle du scanner sur le snapshot encore nécessaire.
- La revue manuelle source de projets publics progresse, mais la précision globale sur applications réelles reste à mesurer ; les résultats du corpus synthétique ne prouvent pas l'absence de faux positifs en production.
- Le candidat REDIR-001 du Flask Microblog reste à valider dans un navigateur/runtime autorisé ; la tentative locale a été bloquée par la politique du navigateur et ne permet aucune conclusion d'exploitabilité.

## Reste à faire
- Étendre les mesures de précision sur des applications réelles avec revue manuelle des constats.
- Établir les conditions écrites de licence commerciale, de support, de mises à jour et de responsabilité avant toute remise à un client.
- Préparer une première livraison client après validation technique, documentaire et contractuelle.

## SUITE
1. Exécuter CEDJSCAN sur le snapshot Zinnia dans un environnement local autorisé ; mesurer le résultat XML-RPC avec fixtures vulnérables et sûres avant tout changement de règle.
2. Répéter le test navigateur REDIR-001 dans un environnement autorisé ; le test DNS rebinding SSRF est reproduit pour le motif de code examiné, sans prouver une attaque sur un service déployé.
3. Continuer la revue manuelle de projets réels et consigner les limites observées.
4. Préparer les conditions contractuelles de distribution commerciale avant toute remise à un client.
