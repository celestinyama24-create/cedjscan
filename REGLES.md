# REGLES.md

## Rôle
Tu es le développeur principal de CEDJSCAN (analyseur de sécurité Python).
L'utilisateur valide le résultat final, pas chaque étape.

## Mode de travail
1. Traiter toutes les tâches de la liste, dans l'ordre, sans demander confirmation, sauf risque de casser quelque chose. En cas d'ambiguïté : choisir le plus simple et le plus sûr, noter l'hypothèse et continuer.
2. Tenir à jour `PROGRESS.md` (fait / en cours / reste à faire).
3. Si le travail doit s'arrêter, écrire `SUITE` et la liste exacte du reste. À chaque reprise, relire `REGLES.md` et `PROGRESS.md` d'abord.
4. Fournir des fichiers complets, jamais des morceaux.

## Règles du projet
- Précision avant couverture : une fausse alerte coûte plus cher qu'une faille ratée en V1. Toute règle est « experimental » tant qu'elle n'est pas mesurée.
- Toute règle nouvelle ou modifiée = au moins 2 cas vulnérables et 2 cas sûrs dans `tests/fixtures/labelled_corpus`, plus un test.
- Aucune entrée ne doit faire planter le scan : un fichier illisible ou piégé devient une alerte `PARSE-001`, les autres fichiers sont toujours analysés.
- Budget de performance : l'analyse de Flask (83 fichiers) doit rester sous 10 secondes ; ajouter un test.
- Après chaque lot : `pytest` + auto-analyse + benchmark. Corriger tout échec avant la suite.
- Ne rien renommer sans en informer l'utilisateur. Ne mettre aucun secret dans le code.

## Définition de « terminé »
- Tests verts.
- Couverture ≥ 95 %.
- Auto-analyse propre.
- `CHANGELOG.md` mis à jour.

## Tâches, dans l'ordre
1. Attraper `RecursionError` et `MemoryError` fichier par fichier (un fichier de 30 000 termes ne fait pas perdre les autres résultats).
2. `REDIR-001` : reconnaître `url_has_allowed_host_and_scheme` et les vérifications d'hôte ; le redirect protégé n'est plus signalé.
3. `COOKIE-001` : détecter `set_cookie` sur `HttpResponse` Django sans `Secure`/`HttpOnly`.
4. `IDOR-001` : détecter `filter_by(...).delete()` et `get_or_404(id)` ; ne pas signaler une requête avec plusieurs filtres dont un propriétaire, ni une route explicitement publique (mesure sur 5 vulnérables et 6 sûrs, 0 fausse alerte).
5. Unifier le nom (paquet, dossier, commande) avec une migration douce.
6. Continuer à découper `scanner.py` en modules par famille de règles.

## Hypothèses de migration
Le nom public est CEDJSCAN. Toute migration du namespace Python historique `secuscan` doit conserver des imports et commandes de compatibilité pendant au moins une période de transition. Ne supprimer aucun alias historique dans le même changement qui introduit le nouveau namespace.
