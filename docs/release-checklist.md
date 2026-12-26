# Checklist de préparation d'une version CEDJSCAN

Cette checklist encadre la préparation d'une livraison. La création d'un artefact
ne vaut pas autorisation de distribution au public ou à un client.

## Avant de créer un tag

- [ ] Confirmer la version dans `pyproject.toml` et `cedjscan/__init__.py`.
- [ ] Mettre à jour `CHANGELOG.md` avec les changements réellement livrés.
- [ ] Relire `README.md`, `docs/installation.md` et les limites connues.
- [ ] Exécuter la matrice complète Python 3.10 à 3.14.
- [ ] Confirmer une couverture d'au moins 95 %.
- [ ] Confirmer l'auto-analyse, le corpus labellisé, les scans propres et les benchmarks.
- [ ] Vérifier les dépendances et les fichiers inclus dans wheel et sdist.
- [ ] Revoir les résultats sur des projets réels ; classer les candidats non confirmés.
- [ ] Vérifier les droits sur le code, les dépendances, les noms et les éléments graphiques.
- [ ] Préparer le contrat/licence de distribution et les conditions de support.

## Générer les distributions

Le workflow `Release artifacts` peut être lancé manuellement depuis l'onglet Actions pour vérifier un candidat sans créer de tag. Pour une version formelle, créer un tag `vX.Y.Z` correspondant exactement à la version du paquet.
Le workflow `Release artifacts` construit le wheel et le sdist, vérifie les
métadonnées, installe le wheel dans un environnement vierge, teste les commandes
et produit les empreintes SHA-256.

Les artefacts restent attachés à l'exécution GitHub Actions. Ils ne sont pas
publiés automatiquement sur PyPI et aucune release publique n'est créée
automatiquement.

## Avant de remettre le paquet à un client

- [ ] Vérifier que le client dispose d'une autorisation écrite/licence valide.
- [ ] Fournir le wheel, le fichier SHA256SUMS et la documentation d'installation.
- [ ] Fournir les notes de version et les limites connues.
- [ ] Définir le canal de support, les délais et la procédure de signalement.
- [ ] Définir la politique de mises à jour et de correction des vulnérabilités.
- [ ] Ne jamais promettre l'absence de vulnérabilités ni une certification inexistante.

## Blocage juridique actuel

Le fichier `LICENSE` actuel est propriétaire et indique explicitement qu'aucune
licence n'est accordée sans autorisation écrite préalable. Il ne doit pas être
remplacé automatiquement par une licence open source. Avant toute remise ou
vente, le titulaire des droits doit établir les conditions écrites applicables
(prix, durée, nombre d'utilisateurs, redistribution, support, mises à jour,
responsabilité et résiliation). Faire vérifier ces conditions par un juriste
compétent dans la juridiction concernée.
