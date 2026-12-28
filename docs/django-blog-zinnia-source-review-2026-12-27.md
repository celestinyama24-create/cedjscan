# Revue source Django Blog Zinnia — 2026-12-27

## Périmètre

Projet public : `Fantomas42/django-blog-zinnia`, branche `develop`, snapshot épinglé depuis les résultats GitHub au commit `881101a9d1d455b2fc581d6f4ae0947cdd8126c6`.

Fichiers examinés : `zinnia/xmlrpc/pingback.py`, `zinnia/xmlrpc/__init__.py`, `demo/urls.py`, `docs/getting-started/configuration.rst`, `zinnia/ping.py`, `zinnia/views/trackback.py`, `zinnia/views/quick_entry.py`, `zinnia/views/comments.py`, `zinnia/xmlrpc/metaweblog.py`, `demo/settings.py`, `docs/extensions/settings.py`, ainsi que `zinnia/tests/test_pingback.py`.

Cette revue est statique. Aucun serveur du projet ni cible externe n'a été exécuté ou contacté.

## Candidat SSRF dans le service Pingback XML-RPC

**Emplacement :** `zinnia/xmlrpc/pingback.py`, fonction `pingback_ping(source, target)`.

Chaîne observée :
1. `source` est un argument de la méthode XML-RPC Pingback, donc une valeur fournie par l'appelant distant.
2. La méthode exécute directement `urlopen(source)` pour récupérer le document source.
3. Aucune validation préalable du schéma, de l'hôte, de l'adresse IP résolue ou des redirections n'est visible dans cette fonction.
4. Le service Pingback est enregistré dans `ZINNIA_XMLRPC_PINGBACK` et la configuration de démonstration expose `handle_xmlrpc` sur `/xmlrpc/`. La documentation explique comment activer ce service ; l'exposition effective dépend de la configuration du déploiement.

**Évaluation : candidat SSRF fort au niveau source**, à confirmer dans un environnement contrôlé avec les dépendances exactes et une configuration qui active XML-RPC. La fonction n'impose pas d'authentification avant la récupération de `source`. L'impact concret dépend du réseau accessible au processus, des restrictions de sortie et du comportement de l'URL opener. Cette revue ne démontre pas qu'une instance déployée a été attaquée.

### Limites de tests constatées

Dans `zinnia/tests/test_pingback.py`, le test remplace `zinnia.xmlrpc.pingback.urlopen` par `fake_urlopen`. Ce faux opener n'accepte que le domaine du site de test et renvoie une erreur pour les autres domaines. Il empêche donc ces tests unitaires d'exercer le comportement réseau réel vers des destinations externes ou internes ; il ne constitue pas une protection de production.

### Remédiations recommandées

- N'autoriser que les schémas HTTP/HTTPS nécessaires.
- Résoudre puis valider toutes les adresses IPv4 et IPv6 ; refuser loopback, link-local, privées, réservées et métadonnées.
- Connecter à l'adresse validée sans nouvelle résolution non contrôlée, tout en conservant le nom d'hôte pour TLS/SNI.
- Désactiver les redirections automatiques ou revalider chaque destination après redirection.
- Imposer un délai d'attente, une taille maximale de réponse et une limite de lecture.
- Ajouter des tests négatifs pour les destinations loopback, privées, link-local, les redirections vers ces plages et les réponses volumineuses.

## Autres observations et exclusions

- `demo/settings.py` contient `DEBUG = True` et une clé `SECRET_KEY` littérale. Le fichier est explicitement présenté comme configuration de démonstration ; ce constat ne prouve pas que la configuration d'une production réutilise ces valeurs.
- `docs/extensions/settings.py` contient des valeurs de démonstration telles que `secret-key` et des noms de variables d'API. Ce sont des exemples documentaires, pas des secrets de production établis.
- `trackback.py` utilise `csrf_exempt` sur le protocole Trackback entrant. Cette exception semble liée au protocole serveur-à-serveur ; aucun défaut CSRF distinct n'est établi par cette seule observation.
- Les redirections de `quick_entry.py`, `comments.py` et `trackback.py` observées dans les extraits inspectés utilisent des destinations internes construites à partir de routes ou d'objets du modèle ; aucun candidat open redirect n'a été confirmé dans ces fonctions.
- `zinnia/ping.py` récupère aussi des URL externes trouvées dans le contenu d'entrées pour le mécanisme Pingback sortant. Cette fonctionnalité est distincte du paramètre `source` entrant ; son risque dépend des permissions de publication et de la configuration.

## Conclusion pour CEDJSCAN

Cette revue ajoute un candidat SSRF important sur une entrée XML-RPC qui n'est pas nécessairement représentée par les sources de taint HTTP usuelles du scanner. Il faut vérifier si CEDJSCAN le signale ; si ce n'est pas le cas, étudier séparément la modélisation des paramètres XML-RPC avant toute modification de règle.

Aucune règle de détection n'a été modifiée. Aucun résultat de cette revue ne constitue une mesure statistique de précision/rappel ni une certification de sécurité du projet examiné.


## Validation complémentaire — 2026-12-28

### Comportement réseau en laboratoire local

Un test isolé avec urllib.request.urlopen() a démarré un serveur HTTP éphémère lié exclusivement à 127.0.0.1, puis a demandé son URL locale. Résultat : réponse HTTP 200 et corps LOCAL-LAB-ONLY. Le serveur a été arrêté immédiatement après le test. Aucun réseau externe, service interne réel ou métadonnée cloud n'a été contacté.

Cette expérience confirme uniquement que urlopen() peut atteindre une destination loopback lorsqu'on lui passe cette URL. Elle ne reproduit pas l'application Django complète, son routage XML-RPC, ni les dépendances et paramètres exacts de Zinnia ; le candidat SSRF reste donc à confirmer dans l'environnement complet.

### Vérification du chemin de taint CEDJSCAN

L'inspection du code actuel de cedjscan/function_analysis.py, cedjscan/taint_analysis.py et cedjscan/call_rules.py montre que les paramètres sont sondés individuellement, puis que les résumés de taint sont propagés lors d'appels locaux. La reconnaissance explicite des paramètres Pydantic est limitée aux gestionnaires de routes FastAPI. Le gestionnaire pingback_ping(source, target) de Zinnia est une fonction décorée XML-RPC, pas une route FastAPI et ne lit pas un objet request reconnu par les sources usuelles du scanner.

Cela constitue un indice statique sérieux d'un faux négatif possible pour ce motif XML-RPC. Ce n'est pas un résultat de scan : l'exécutable CEDJSCAN n'a pas été lancé sur l'arborescence Zinnia, car l'environnement de travail ne peut pas cloner/télécharger les dépôts GitHub dans son runtime. Aucune règle n'a été modifiée sur la base de cette seule analyse.

### Conclusion actualisée

- Comportement de urlopen() vers loopback : reproduit dans un laboratoire local minimal.
- Vulnérabilité de l'endpoint Zinnia complet : toujours candidate, pas confirmée en runtime applicatif.
- Détection CEDJSCAN : faux négatif plausible selon le chemin de taint examiné, mais non mesuré empiriquement.
- Suite nécessaire : exécuter le scanner sur le snapshot complet dans un environnement local autorisé, puis créer des fixtures XML-RPC vulnérables et sûres avant toute évolution de détection.
