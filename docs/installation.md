# Installation de CEDJSCAN

CEDJSCAN est distribué sous licence propriétaire. Le dépôt public ne constitue pas
une autorisation de copie, de redistribution ou d'utilisation commerciale. Une
distribution à un client doit être accompagnée d'une autorisation ou d'un contrat
de licence écrit du titulaire des droits.

## 1. Prérequis

- Python 3.10 à 3.14 (64 bits recommandé).
- Windows 10/11, macOS ou Linux.
- Un terminal (PowerShell sous Windows, Terminal sous macOS/Linux).

Vérifier Python :

```bash
python --version
```

Sous Windows, si la commande `python` n'est pas reconnue, essayer :

```powershell
py --version
```

## 2. Installation depuis une distribution officielle

Télécharger le fichier wheel `.whl` fourni avec la version autorisée de CEDJSCAN.
Si l'éditeur fournit un fichier `SHA256SUMS.txt`, vérifier l'empreinte avant
l'installation.

Créer un environnement isolé :

**Windows PowerShell**

```powershell
py -3.12 -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
python -m pip install .\cedjscan-0.1.0-py3-none-any.whl
```

**macOS / Linux**

```bash
python3.12 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install ./cedjscan-0.1.0-py3-none-any.whl
```

Remplacer le nom du fichier par celui de la version réellement téléchargée.
L'environnement virtuel évite de mélanger CEDJSCAN avec les bibliothèques
d'autres projets.

## 3. Options complémentaires

Installer les dépendances optionnelles après le wheel, seulement si nécessaire :

```bash
python -m pip install "reportlab>=4.0,<5"  # extra pdf
python -m pip install "flask>=3.0"         # extra web
python -m pip install "pip-audit>=2.9.0"   # extra security
```

- `pdf` : génération de rapports PDF (dépendance `reportlab`).
- `web` : tableau de bord local (dépendance `flask`).
- `security` : audit des dépendances (outil `pip-audit`).

Ces commandes installent les mêmes dépendances optionnelles déclarées dans le
paquet. Si CEDJSCAN est installé depuis un index privé configuré par l'éditeur,
les extras peuvent être demandés directement avec `cedjscan[pdf,web,security]`.

## 4. Vérifier l'installation

```bash
cedjscan --version
cedjscan --help
```

L'ancien exécutable `secuscan` reste disponible comme alias de compatibilité.
La commande recommandée est `cedjscan`.

## 5. Premier scan

Analyser un projet :

```bash
cedjscan ./mon-projet --language fr
```

Générer un rapport JSON sans enregistrer l'analyse dans l'historique :

```bash
cedjscan ./mon-projet --json --no-history > rapport.json
```

Générer les rapports PDF et SARIF (après installation de l'extra PDF) :

```bash
cedjscan ./mon-projet --language fr --pdf rapport.pdf --sarif rapport.sarif
```

Le code de sortie vaut :
- `0` : aucun constat au-dessus du seuil demandé ;
- `1` : au moins un constat au-dessus du seuil ;
- `2` : erreur d'analyse ou d'audit.

Un constat est un résultat d'analyse statique à vérifier. Il ne constitue pas,
à lui seul, une preuve d'exploitation. De même, l'absence de constat ne prouve
pas qu'une application est exempte de vulnérabilités.

## 6. Tableau de bord local

Après installation de l'extra `web` :

```bash
cedjscan --web
```

Ouvrir `http://127.0.0.1:5000` sur la même machine. Le tableau de bord est
conçu pour une utilisation locale et n'est pas destiné à être exposé directement
sur Internet.

## 7. Données et confidentialité

Par défaut, les rapports d'historique sont enregistrés localement dans
`~/.cedjscan/history` (ou le profil utilisateur correspondant sous Windows).
Ils ne sont pas envoyés automatiquement à l'éditeur. Les rapports peuvent
contenir des chemins de fichiers, noms de fonctions, extraits ou informations
sensibles du projet : protégez-les comme des données confidentielles.

L'audit de dépendances interroge des bases publiques et nécessite une connexion
Internet. Les dépendances du projet cible ne sont pas installées ni exécutées
par CEDJSCAN.

## 8. Désinstallation

Désactiver l'environnement virtuel, puis supprimer son dossier `.venv`.
Si CEDJSCAN a été installé dans un environnement partagé, utiliser :

```bash
python -m pip uninstall cedjscan
```

La désinstallation du paquet ne supprime pas automatiquement les rapports
conservés dans le dossier d'historique.

## 9. Support et signalement

Avant de transmettre un rapport de scan ou un journal de diagnostic, retirer
les secrets, tokens, mots de passe, données personnelles et chemins confidentiels.
Le dépôt de développement est :

https://github.com/celestinyama24-create/cedjscan
