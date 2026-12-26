# PROGRESS.md

Dernière mise à jour : 2026-12-26

## Fait
- Inventaire et audit initial du moteur, des tests, de la CI et du packaging.
- Nom public du projet unifié en CEDJSCAN ; dépôt GitHub `celestinyama24-create/cedjscan`.
- CI validée sur Python 3.10 à 3.14.
- PR #183 : règle expérimentale DATA-001 intégrée.
- PR #184 : correction du marquage DATA-001 après réaffectation ; tests de régression verts sur les huit contrôles GitHub.
- Tâche 1 : le moteur attrape déjà `RecursionError` et `MemoryError` par fichier, retire les constats partiels et émet `PARSE-001`. Un test de continuité existe pour `RecursionError`.

## En cours
- Tâche 1 : ajouter un test de continuité spécifique à `MemoryError` et vérifier les chemins secondaires du scan.
- Tâche 2 : REDIR-001, validation positive explicite d'hôte / `url_has_allowed_host_and_scheme`.
- Tâche 3 : COOKIE-001, cas explicite `HttpResponse.set_cookie` Django.
- Tâche 4 : IDOR-001, suppression ORM via `filter_by(...).delete()`, filtres propriétaire cumulés, routes explicitement publiques et corpus 5 vulnérables / 6 sûrs.
- Ajouter le test de performance Flask (83 fichiers, moins de 10 secondes).
- Créer / maintenir CHANGELOG.

## Reste à faire
- Exécuter après le lot : pytest complet, auto-analyse CEDJSCAN, benchmark corpus et benchmark Flask 83 fichiers ; corriger tout échec.
- Tâche 5 : migration douce du namespace et du dossier Python vers `cedjscan`, tout en conservant les imports et commandes `secuscan` compatibles.
- Tâche 6 : poursuivre l'extraction de familles de règles hors de `scanner.py` sans modifier leur comportement.
- Mesurer la couverture et atteindre au moins 95 %.
- Vérifier une auto-analyse propre et mettre à jour le changelog avant de déclarer le lot terminé.

## SUITE
1. Terminer les modifications REDIR-001, COOKIE-001 et IDOR-001.
2. Compléter les cas labellisés vulnérables et sûrs et leurs tests.
3. Ajouter le test Flask 83 fichiers < 10 s.
4. Lancer pytest, auto-analyse et benchmark ; corriger les échecs.
5. Préparer la migration douce du namespace `secuscan` vers `cedjscan`.
6. Extraire une famille supplémentaire de règles de `scanner.py`.
