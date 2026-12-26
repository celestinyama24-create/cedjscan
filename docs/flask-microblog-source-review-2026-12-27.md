# Revue source Flask Microblog — 2026-12-27

## Périmètre

Projet public épinglé : `miguelgrinberg/microblog`, commit
`a975ef64864354867c88e0ed3a17ba7d17dca752`.

Sources inspectées : `app/cli.py`, `app/auth/routes.py`,
`app/auth/forms.py`, `app/api/users.py`, `app/models.py`,
`app/__init__.py`, `config.py` et `README.md`.

Cette revue est une analyse statique manuelle du code source. Aucun test
d'exploitation navigateur ou runtime n'a été exécuté.

## Revue des quatre alertes du benchmark

| Règle | Emplacement | Évaluation |
|---|---|---|
| `CMD-001` | `app/cli.py`, commande `translate init` | **Motif fort d'injection de commande.** L'argument Click `lang` est concaténé à une chaîne passée à `os.system()`. La valeur n'est pas validée dans la commande ni par un validateur WTForms. La portée est une commande CLI locale ; l'exploitabilité à distance n'est pas établie. |
| `REDIR-001` | `app/auth/routes.py`, traitement de `next` | **Candidat à conserver.** Le code rejette les URL dont `urlsplit(next_page).netloc` est non vide, mais ne valide pas explicitement le schéma. Le comportement navigateur des formes atypiques doit être vérifié avant de conclure à une redirection exploitable. |
| `IDOR-001` | `app/api/users.py`, `get_followers` | **Dépend de la politique d'accès.** Un jeton valide est requis, mais le propriétaire de l'identifiant n'est pas comparé à l'appelant. Le profil utilisateur expose explicitement le lien followers. Cela suggère une API de graphe social intentionnelle, sans prouver que les relations doivent être publiques. |
| `IDOR-001` | `app/api/users.py`, `get_following` | **Même conclusion.** Authentification présente, contrôle de propriété absent, lien explicitement publié dans la représentation utilisateur. À conserver comme candidat à revue humaine, sans le classer comme vulnérabilité confirmée ni faux positif démontré. |

## Lacunes et observations supplémentaires

### Recherche utilisateur par chaîne d'appels

`get_user` utilise `db.get_or_404(User, id).to_dict()` et n'apparaît
pas dans les quatre alertes du rapport. Le contrôle local de propriété est
absent, mais `User.to_dict()` omet l'e-mail par défaut et renvoie des
métadonnées de profil. L'API est authentifiée par jeton. Sans politique
indiquant que les profils doivent être privés, ce cas ne constitue pas une
preuve de vulnérabilité. Il confirme néanmoins une limite de couverture AST
sur les appels ORM chaînés, à traiter avec des cas privés et publics appariés.

### Clé secrète de secours dans la configuration

`config.py` définit `SECRET_KEY` depuis l'environnement, avec la valeur de
repli littérale `you-will-never-guess`. Si le déploiement oublie la variable
d'environnement, cette valeur connue devient la clé effective. Le benchmark
à quatre alertes ne l'a pas signalée : c'est une piste de faux négatif pour
la détection des secrets de configuration. Le dépôt est un projet de tutoriel ;
cela ne prouve pas qu'une instance de production utilise cette valeur.

### Interprétation de la redirection

Le test actuel de `netloc` bloque les URL absolues usuelles et les URL
commençant par `//`, mais le code ne fait pas d'allowlist explicite de
schéma. Une analyse `urlsplit` seule ne suffit pas à prouver que le navigateur
exécutera ou suivra une destination dangereuse. Un test de comportement
dans un navigateur isolé est requis.

## Conclusion

Les quatre alertes du rapport ont un contexte source plausible : une
injection de commande forte, une redirection à valider en runtime et deux
alertes IDOR dont la justesse dépend de la politique de visibilité du graphe
social. La revue a aussi relevé une valeur de repli `SECRET_KEY` non
signalée dans le rapport et une limite de détection des appels ORM chaînés.

Aucune règle du scanner n'a été modifiée. Aucun résultat de cette revue ne
constitue une mesure statistique de précision/rappel ou une certification
de sécurité en production.

## Suites proposées

1. Ajouter un cas de configuration avec `SECRET_KEY` de repli connue et
   son contre-exemple utilisant une valeur issue de l'environnement ; vérifier
   le comportement actuel avant de concevoir une règle.
2. Tester les variantes de redirection dans un navigateur isolé, sans cible
   externe réelle.
3. Concevoir des fixtures appariées pour profils publics et ressources
   privées avant d'élargir IDOR aux appels ORM chaînés.
4. Garder l'injection de commande CLI distincte d'une affirmation
   d'exploitabilité distante.
