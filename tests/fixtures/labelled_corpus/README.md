# Corpus de sécurité labellisé

Ce corpus est un jeu de régression **curaté dans le dépôt**. Chaque fichier est un petit cas synthétique dont l'étiquette est définie par son emplacement :

- `vulnerable/` : le scanner doit produire au moins une règle attendue pour le risque illustré.
- `clean/` : le scanner ne doit produire aucune alerte de sécurité.

Les cas vulnérables couvrent l'injection SQL, le XSS réfléchi, la SSRF, l'injection de commande, les redirections non validées, les cookies Django et les secrets codés en dur, y compris les valeurs de secours littérales utilisées avec des variables d'environnement.

Les cas propres couvrent les requêtes SQL paramétrées, les URL constantes, les réponses explicitement en texte brut, les redirections validées, les cookies sécurisés, les contrôles de propriété et les secrets chargés obligatoirement depuis l'environnement sans valeur littérale de secours.

Ce corpus ne constitue pas encore un benchmark indépendant représentatif de la production. Les étiquettes décrivent les exemples synthétiques, pas une validation humaine de projets tiers. Les métriques agrégées seront ajoutées dans une étape distincte.

Les cas IDOR incluent également des requêtes ORM conservées dans des variables locales, avec variantes non protégées et filtres de propriétaire authentifié.
