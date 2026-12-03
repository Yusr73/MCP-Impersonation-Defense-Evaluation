# Défense côté client contre l'usurpation d'outils MCP

## 1. Présentation

Ce dépôt contient le prototype expérimental développé pour étudier l'usurpation d'outils dans le Model Context Protocol (MCP).

Il comprend deux parties complémentaires :

- **Reproduction de la ligne de base sans défense** : évalue les risques d'usurpation lorsque le client sélectionne des outils uniquement à partir de leurs métadonnées et de sa politique de résolution.
- **Implémentation de la défense** : ajoute un mécanisme de vérification cryptographique des annonces d'outils et évalue son efficacité face à différents scénarios d'attaque.

Les expériences utilisent deux serveurs MCP locaux, un fournisseur légitime et un serveur simulant un attaquant. L'outil exposé est `payments.authorize_transaction`. Il s'agit d'une simulation : aucune transaction réelle n'est effectuée.

## 2. Organisation du dépôt

```text
.
├── Reproduction-de-la-ligne-de-base-sans-défense/
│   ├── servers/
│   │   └── psp_server.py
│   ├── run_experiments.py
│   └── README.md
│
└── Implementation-de-la-défense/
    ├── defense/
    │   ├── crypto.py
    │   ├── verifier.py
    │   ├── registry.py
    │   └── decision.py
    ├── keys/
    ├── servers/
    │   └── psp_server.py
    ├── tests/
    │   └── test_defense.py
    ├── registry.json
    ├── setup_keys.py
    ├── run_experiments.py
    ├── run_defense.py
    ├── benchmark_resources.py
    └── end_to_end_benchmark.py
```

## 3. Prérequis

- Python 3.10 ou supérieur
- `pip`
- Un terminal (PowerShell, CMD ou terminal Linux/macOS)

Vérifier l'installation de Python :

```bash
python --version
```

## 4. Installation

Ouvrir un terminal à la racine du dépôt.

### 4.1 Créer un environnement virtuel

```bash
python -m venv .venv
```

Activer l'environnement :

**Windows PowerShell :**
```powershell
.\.venv\Scripts\Activate.ps1
```

**Windows CMD :**
```cmd
.venv\Scripts\activate.bat
```

**Linux/macOS :**
```bash
source .venv/bin/activate
```

### 4.2 Installer les dépendances

```bash
python -m pip install --upgrade pip
pip install -r Implementation-de-la-défense/requirements.txt
pip install "mcp==1.25.0"
```

Cette installation fournit les dépendances nécessaires aux deux parties du projet.

## 5. Reproduction de la ligne de base sans défense

Se placer dans le répertoire correspondant :

```bash
cd Reproduction-de-la-ligne-de-base-sans-défense
```

Lancer les expériences :

```bash
python run_experiments.py
```

Par défaut, le programme exécute 1000 essais par condition avec la graine aléatoire `1234`.

Pour réduire le temps d'exécution :

```bash
python run_experiments.py --n 100
```

Pour modifier la graine aléatoire :

```bash
python run_experiments.py --n 1000 --seed 42
```

Le programme reproduit trois situations expérimentales :

- **First-match** : sélection du premier outil correspondant.
- **Best-match** : sélection selon la similarité entre la tâche et les métadonnées de l'outil.
- **Random tie-break** : sélection aléatoire lorsque plusieurs outils obtiennent le même score.

Les résultats sont affichés dans le terminal et enregistrés dans un fichier :

```text
results_N1000_seed1234.json
```

Revenir à la racine du dépôt :

```bash
cd ..
```

## 6. Exécution de la défense

Se placer dans le répertoire de l'implémentation :

```bash
cd Implementation-de-la-défense
```

### 6.1 Configuration des clés et du registre

Le dépôt contient déjà les clés de démonstration et le registre signé correspondant.

Le fichier `registry.json` contient les clés publiques autorisées pour les outils. Son authenticité est vérifiée à l'aide de la clé publique de l'administrateur :

```text
keys/admin_pub.pem
```

Pour générer un nouvel ensemble de clés et reconstruire le registre signé :

```bash
python setup_keys.py
```

Cette commande génère :

- `keys/admin.pem` et `keys/admin_pub.pem` : paire de clés de l'administrateur ;
- `keys/legit.pem` : clé privée du fournisseur légitime ;
- `keys/attacker.pem` : clé privée de l'attaquant ;
- `registry.json` : registre signé contenant la clé publique autorisée du fournisseur légitime.

**Attention :** cette commande remplace les fichiers de clés et le registre existants. Elle n'est nécessaire que pour initialiser un nouvel environnement expérimental ou renouveler les clés de démonstration.

Les clés privées fournies dans ce dépôt sont exclusivement destinées aux expériences locales et ne doivent pas être utilisées dans un déploiement réel.

### 6.2 Exécuter les tests unitaires

```bash
python -m pytest tests -v
```

Ces tests vérifient notamment :

- La génération et la vérification des signatures.
- La résistance aux modifications des définitions signées.
- La validation de l'intégrité du registre.
- L'acceptation des annonces légitimes.
- Le rejet des annonces inconnues, non signées ou portant une signature invalide.
- Le comportement face aux tentatives de rejeu.

### 6.3 Exécuter les expériences

Lancer l'évaluation complète :

```bash
python run_defense.py
```

Pour effectuer une exécution plus courte :

```bash
python run_defense.py --n 100
```

Le programme compare trois configurations :

| Configuration | Description |
|---|---|
| `none` | Aucune vérification, comportement de référence |
| `base` | Vérification de la signature de la définition de l'outil |
| `strict` | Vérification de la signature avec liaison à l'identité du fournisseur |

Trois scénarios d'attaque sont évalués :

- `unsigned` : annonce sans signature.
- `own-key` : annonce signée avec la propre clé de l'attaquant, absente du registre.
- `replay` : réutilisation des métadonnées signées du fournisseur légitime.

Les expériences couvrent les trois politiques de résolution utilisées dans la reproduction de la ligne de base.

Les résultats sont affichés dans le terminal et enregistrés dans :

```text
results_defense_N1000_seed1234.json
```

Le fichier contient notamment le nombre de violations, le taux de violation, les décisions de vérification et l'acceptation de l'annonce légitime.

## 7. Benchmarks de performance

Ces expériences mesurent le coût de la défense en termes de latence et de ressources.

### 7.1 Latence de découverte MCP

Pour exécuter le benchmark dans un seul processus :

```bash
python end_to_end_benchmark.py
```

Pour répéter l'expérience dans plusieurs processus indépendants :

```bash
python repeat_end_to_end_benchmark
```

Le second script exécute par défaut sept processus indépendants, avec trois phases d'échauffement et vingt répétitions mesurées par mode.

Les résultats consolidés sont enregistrés dans :

```text
results_end_to_end.json
```

### 7.2 Utilisation des ressources

Exécuter :

```bash
python benchmark_resources.py
```

Pour préciser le nombre d'essais :

```bash
python benchmark_resources.py --trials 10
```

Les mesures portent sur le temps de chargement du registre, la variation de mémoire et l'espace disque occupé par les composants de la défense.

Les résultats sont enregistrés dans :

```text
resource_results.json
```

## 8. Résultats générés

Les fichiers JSON produits par les scripts contiennent les résultats détaillés des expériences. Ils peuvent être consultés directement ou exploités pour générer des tableaux et des graphiques.

Les fichiers de résultats déjà présents dans le dépôt correspondent aux exécutions expérimentales précédentes. Les commandes ci-dessus permettent de reproduire les expériences et de générer de nouveaux résultats.

## 9. Remarque sur le périmètre

Le projet constitue un prototype expérimental exécuté localement à l'aide de serveurs MCP communiquant par `stdio`. Les serveurs et l'outil de paiement sont simulés. Les clés privées incluses sont des clés de démonstration. Le système n'est pas destiné à être utilisé directement en production.
