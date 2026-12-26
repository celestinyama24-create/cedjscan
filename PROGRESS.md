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
- CI du lot PR #185 : 670 tests réussis sur Python 3.10 à 3.14 ; corpus labellisé = 13 TP, 0 FP, 0 FN ; benchmark contrôle d'accès (40 tests), scan propre et benchmark de projets publics réussis.
- Fichiers de pilotage `REGLES.md`, `PROGRESS.md` et `CHANGELOG.md` ajoutés.

## En cours
- Tâche 5 : implémentation canonique copiée dans `cedjscan/` ; wrappers de compatibilité `secuscan`, nouvelle commande, nouveau dossier d'historique avec réutilisation de l'ancien, et prise en charge des anciens rapports.
- Tâche 6 : extraction supplémentaire de familles de règles hors de `scanner.py`.
- Mesure de la couverture globale et progression vers le seuil de 95 %.

## Reste à faire
- Terminer la migration du paquet et du dossier sans casser les imports ni la commande historique.
- Extraire une famille supplémentaire de règles de `scanner.py`, puis vérifier l'absence de régression.
- Ajouter/activer la mesure de couverture et atteindre au moins 95 %.
- Refaire après chaque lot : pytest complet, auto-analyse, benchmark corpus, benchmark Flask 83 fichiers et scans de référence.
- Déclarer le projet terminé uniquement avec tests verts, couverture ≥ 95 %, auto-analyse propre et changelog à jour.

## SUITE
1. Valider la migration du namespace et du dossier avec la matrice CI Python 3.10–3.14.
2. Vérifier les imports historiques `secuscan.*`, l'ancien exécutable et les rapports / historiques hérités.
3. Fusionner la migration seulement si les tests, l'auto-analyse et les benchmarks restent verts.
4. Extraire une famille de règles de `scanner.py` vers un module dédié sans changer les résultats.
5. Activer la couverture dans la CI, mesurer le pourcentage et combler les lacunes jusqu'à ≥ 95 %.
6. Lancer pytest, auto-analyse, corpus, scan Flask 83 fichiers et benchmarks publics ; corriger tout échec.
