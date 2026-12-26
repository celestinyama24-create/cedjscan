# Changelog

Toutes les modifications notables de CEDJSCAN sont consignées ici.

## [Unreleased]
- Renforcement de la résilience du scan fichier par fichier face aux erreurs de ressources.
- Précision de REDIR-001 pour les validations explicites de destination et d'hôte.
- Couverture COOKIE-001 des cookies de session Django via HttpResponse.
- Extension expérimentale d'IDOR-001 aux suppressions ORM et aux filtres d'accès.
- Ajout de cas au corpus de régression labellisé et d'un budget de performance Flask.
- Préparation de la migration douce du namespace historique `secuscan` vers `cedjscan`.
