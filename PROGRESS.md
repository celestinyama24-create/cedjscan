# PROGRESS.md

Dernière mise à jour : 2026-12-28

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

## État de la feuille de route

La feuille de route de référence est désormais `FEUILLE_DE_ROUTE_CEDJSCAN.md`. Les phases doivent être exécutées strictement dans l'ordre ; aucune phase suivante ne commence avant validation complète de la phase en cours.

### Phase 0 — terminée

- 0.1 REDIR-001 : quatre cas vulnérables détectés ; quatre cas sûrs non signalés. Les gardes qui rejettent toute destination avec un schéma ou une autorité et ne conservent que les chemins relatifs sont reconnus. `url_for` et `reverse` restent acceptés.
- 0.2 COOKIE-001 : quatre cas vulnérables détectés ; aucun cas sûr signalé. Les options explicites dans un dictionnaire local transmis par `**options` sont résolues ; `delete_cookie` est ignoré.
- 0.3 IDOR-001 : sept cas vulnérables détectés ; aucun cas sûr signalé. Couverture de `filter(pk=...).delete()`, `filter_by(...).delete()`, `get_object_or_404`, `get_or_404` suivi d'une écriture, filtres propriétaires multi-conditions, accès lié à `request.user` et route publique explicite.
- Les six tests d'acceptation `tests/test_user_corpus.py` passent dans la suite complète. CI : 725 tests réussis et couverture 95,33 % sur Python 3.10, 3.11, 3.12, 3.13 et 3.14 ; analyse propre Flask/Django et benchmark de contrôle d'accès réussis.
- Corpus labellisé enrichi de cas vulnérables/sûrs correspondants. README et CHANGELOG actualisés. PR #227 fusionnée (commit `aa4393e7b1f7f566db5991b47936716dc4964bc9`).

## En cours

- Phase 1 — mesurer honnêtement.
- 1.1 : corpus caché isolé en place (30 vulnérables / 30 sûrs, 7 familles) ; seuils initiaux rappel 75–80 % et zéro fausse alerte par famille. Les métriques effectives attendent l'exécution CI.
- 1.2 : générateur de 35 variantes (5 par famille : alias d'import, variable intermédiaire, f-string, helper, méthode de classe) ; le rapport des variantes manquées attend l'exécution CI.
- 1.3 : porte cachée et test de porte volontairement cassée ajoutés. Les mesures externes VulPy/PyGoat et le scan propre Requests restent à intégrer et valider.
- Décision : le banc caché reste séparé du corpus de développement ; les résultats synthétiques sont des mesures de régression, pas une garantie de précision en production.

## Reste à faire

- Phase 1 : banc caché 30 vulnérables / 30 sûrs ; générateur de variantes (au moins cinq par règle) ; seuils CI et test de porte volontairement cassée ; tableau rappel/précision par famille publié dans le README.
- Phase 2 : chemin de données, niveau de confiance et filtrage, mécanisme ignore/configuration, corrections proposées en aperçu puis application explicite.
- Phase 3 : règles SQL Postgres/Supabase, Android/Flutter, secrets mesurés, audit intégré des dépendances.
- Phase 4 : cache, parallélisme déterministe, analyse incrémentale et banc de performance CI.
- Phase 5 : règles pilotées par données, fuzzing, ruff/mypy/complexité, documentation de sécurité et contribution.
- Phase 6 : action GitHub et hook pre-commit, commentaires PR différentiels, publication PyPI avec publication de confiance, rapport client PDF.

## SUITE

1. Exécuter et valider `make bench-hidden` : 30 vulnérables / 30 sûrs, rappel et fausses alertes par famille, seuils respectés.
2. Exécuter `make bench-variants` : cinq variantes par famille et rapport explicite des variantes manquées.
3. Mesurer VulPy et PyGoat avec triage source des constats, puis mesurer le scan propre de Requests et le baseline Flask.
4. Faire échouer le CI sur seuils manqués et sur une porte volontairement cassée.
5. Générer et publier le tableau rappel/précision par famille dans le README ; seulement alors déclarer la phase 1 terminée.
