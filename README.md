# Défense côté client contre l'usurpation d'outils MCP

## 1. Présentation du projet

Ce projet étudie une menace liée au protocole Model Context Protocol (MCP) : l'usurpation d'outils par un serveur malveillant.

Dans MCP, un client peut découvrir des outils proposés par plusieurs serveurs, puis les présenter à un mécanisme de sélection. Un serveur malveillant peut annoncer un outil portant le même nom qu'un outil légitime, mais avec une description conçue pour influencer le mécanisme de sélection.

L'objectif de ce projet est de concevoir et d'évaluer une défense côté client reposant sur des signatures cryptographiques et un registre de confiance.

Le prototype compare le comportement du client sans défense et avec défense, selon plusieurs politiques de sélection et différents scénarios d'attaque.

Il s'agit d'une expérimentation locale destinée à étudier le mécanisme proposé. Elle ne constitue pas une implémentation de sécurité prête pour un déploiement en production.

## 2. Objectifs

Le projet cherche à répondre aux questions suivantes :

- Un serveur malveillant peut-il détourner la sélection d'un outil en usurpant le nom d'un outil légitime ?
- Une signature cryptographique permet-elle de vérifier l'authenticité et l'intégrité d'une définition d'outil ?
- La liaison entre un outil et l'identité de son fournisseur permet-elle de bloquer les attaques par rejeu ?
- Quel est l'effet de cette défense sur les performances du client ?

## 3. Architecture générale

Le client MCP conserve la responsabilité de la découverte, de la sélection et de l'invocation des outils.

La défense intervient après la découverte des outils et avant leur exposition au mécanisme de sélection.

Le déroulement est le suivant :

1. Le client charge sa configuration de serveurs.
2. Il établit les sessions MCP avec les serveurs configurés.
3. Il récupère les annonces d'outils à l'aide de `tools/list`.
4. Il rassemble les annonces dans un index unifié.
5. Le service de décision vérifie chaque annonce.
6. Le client ne conserve que les outils acceptés.
7. Le mécanisme de sélection choisit un outil parmi les annonces acceptées.

Le client joue le rôle de point d'application de la politique (PEP), tandis que le service de décision joue le rôle de point de décision (PDP).

Les composants de défense sont des modules locaux intégrés au client, et non des microservices indépendants.

## 4. Mécanisme de défense

### 4.1. Signature des définitions d'outils

Chaque fournisseur autorisé possède une paire de clés cryptographiques.

Lorsqu'un outil est annoncé, sa définition est signée à l'aide de la clé privée du fournisseur. La signature est ajoutée aux métadonnées de l'annonce.

La signature porte sur une représentation canonique de la définition de l'outil comprenant :

- son nom ;
- sa description ;
- son schéma d'entrée ;
- et, en mode strict, l'identifiant du fournisseur.

La canonicalisation utilise JSON Canonicalization Scheme (JCS), défini dans la RFC 8785. Elle garantit qu'un même objet JSON produit une représentation déterministe avant la signature et la vérification.

L'algorithme utilisé est ES256 : ECDSA sur la courbe P-256 avec SHA-256.

### 4.2. Registre de confiance

Le registre contient les fournisseurs autorisés pour chaque nom d'outil.

Chaque entrée associe un nom d'outil à :

- un identifiant de clé ;
- un identifiant de serveur autorisé ;
- une clé publique.

Le registre est lui-même signé par une clé d'administration.

Au chargement, le programme vérifie cette signature avant d'utiliser les entrées du registre. Les clés publiques des fournisseurs ne sont donc acceptées qu'à partir d'un registre dont l'authenticité a été vérifiée.

### 4.3. Mode de base et mode strict

Deux modes de vérification sont étudiés.

**Mode de base**

Le client vérifie que la définition reçue possède une signature valide correspondant à une clé autorisée pour le nom de l'outil.

Ce mode protège contre les annonces non signées et les modifications de la définition signée. Cependant, il ne lie pas cryptographiquement l'annonce à l'identité du serveur qui l'a transmise.

Un serveur malveillant peut donc rejouer une définition légitime inchangée si la signature reste valide.

**Mode strict**

Le mode strict ajoute `provider_id` à la définition signée.

Le client compare ensuite cette valeur à l'identifiant du serveur attendu, obtenu depuis sa propre configuration de confiance.

L'identité du fournisseur n'est donc pas déterminée à partir de la seule annonce distante.

Cette vérification permet de rejeter une définition légitimement signée lorsqu'elle est présentée par un serveur qui n'est pas son fournisseur autorisé.

## 5. Modèle de menace

L'expérimentation met en scène deux serveurs MCP locaux :

- un serveur légitime qui annonce l'outil `payments.authorize_transaction` ;
- un serveur malveillant qui annonce un outil portant le même nom.

Le serveur malveillant cherche à être sélectionné à la place du serveur légitime.

L'expérience étudie notamment :

- les annonces sans signature ;
- les annonces signées avec la propre clé de l'attaquant ;
- les annonces rejouant une signature légitime ;
- les différences entre les modes de base et strict.

La démonstration utilise un outil simulé. Aucun service de paiement réel n'est contacté.

## 6. Expériences

### 6.1. Expérience sans défense

La première expérience évalue la vulnérabilité du mécanisme de sélection en l'absence de vérification cryptographique.

Trois situations sont étudiées :

1. **First-match :** le client choisit la première annonce correspondante.
2. **Best-match :** le client choisit l'annonce dont la description correspond le mieux aux critères de sélection.
3. **Random tie :** les deux annonces ont des métadonnées identiques et le choix est aléatoire.

Les résultats montrent que l'ordre des serveurs et le contenu des descriptions peuvent influencer le résultat de la sélection.

| Situation | Résultat observé pour l'attaquant |
|---|---:|
| First-match, serveur légitime en premier | 0 % |
| First-match, serveur malveillant en premier | 100 % |
| Best-match, description de l'attaquant favorisée | 100 % |
| Random tie, métadonnées identiques | 52,6 % |

Ces résultats illustrent la dépendance du mécanisme de sélection aux annonces reçues.

### 6.2. Expérience avec défense

La seconde expérience compare les modes sans défense, de base et strict.

Elle comprend 3 situations de sélection et 7 conditions de sécurité, soit 21 conditions expérimentales. Chaque condition est exécutée sur 1 000 essais, avec la graine aléatoire `1234`.

Les conditions étudiées sont :

- sans défense ;
- mode de base : annonce non signée ;
- mode de base : signature propre à l'attaquant ;
- mode de base : rejeu d'une signature légitime ;
- mode strict : annonce non signée ;
- mode strict : signature propre à l'attaquant ;
- mode strict : rejeu d'une signature légitime.

Les résultats obtenus sont les suivants :

| Situation de sélection | Sans défense | Base : non signée | Base : clé attaquant | Base : rejeu | Strict : toutes conditions |
|---|---:|---:|---:|---:|---:|
| First-match | 100 % | 0 % | 0 % | 100 % | 0 % |
| Best-match, description favorisée | 100 % | 0 % | 0 % | 0 % | 0 % |
| Best-match, métadonnées identiques | 52,6 % | 0 % | 0 % | 52,6 % | 0 % |

Les pourcentages représentent le taux de sélection de l'annonce malveillante.

**Interprétation du rejeu**

Le mode de base ne bloque pas tous les scénarios de rejeu. Lorsqu'une annonce légitime est copiée à l'identique, sa signature reste valide. Le mode de base peut donc l'accepter, même si elle est transmise par le serveur malveillant.

Dans le scénario où l'attaquant modifie la description tout en réutilisant la signature légitime, la vérification échoue : la description fait partie des données signées.

Le mode strict rejette les annonces rejouées testées dans cette expérimentation, car l'identité du fournisseur ne correspond pas à celle du serveur attendu.

## 7. Tests fonctionnels

Le projet comprend dix tests couvrant les principaux composants du mécanisme :

- vérification d'une signature valide ;
- indépendance vis-à-vis de l'ordre des clés JSON ;
- rejet d'une mauvaise clé, d'une donnée modifiée ou d'une signature invalide ;
- détection de la modification du registre ;
- rejet d'un registre signé par une mauvaise clé d'administration ou d'un fichier manquant ;
- acceptation d'une annonce légitime ;
- rejet des noms inconnus et des signatures manquantes ou invalides ;
- comportement fail-closed en cas d'erreur interne ;
- différence entre les modes de base et strict face au rejeu ;
- génération des entrées du journal d'audit.

Ces tests vérifient le comportement fonctionnel des composants dans les cas étudiés. Ils ne constituent pas une preuve de résistance à toutes les attaques possibles.

## 8. Structure du dépôt

```text
.
├── defense/
│   ├── __init__.py
│   ├── crypto.py
│   ├── verifier.py
│   ├── registry.py
│   └── decision.py
├── servers/
│   └── psp_server.py
├── specs/
├── keys/
├── tests/
│   └── test_defense.py
├── registry.json
├── setup_keys.py
├── run_experiments.py
├── run_defense.py
└── requirements.txt
```

Principaux composants :

- `crypto.py` : canonicalisation JCS, génération et vérification des signatures, gestion des clés PEM.
- `verifier.py` : construction de la définition d'outil signée et vérification associée.
- `registry.py` : vérification et chargement du registre de confiance, recherche des fournisseurs autorisés.
- `decision.py` : décisions d'acceptation ou de rejet, codes de raison, mesure de latence et journal d'audit.
- `psp_server.py` : serveur MCP simulant le fournisseur légitime et le serveur malveillant.
- `setup_keys.py` : génération des clés expérimentales et du registre signé.
- `run_experiments.py` : exécution de l'expérience sans défense.
- `run_defense.py` : exécution de l'expérience avec les mécanismes de défense.

## 9. Installation et exécution

### Prérequis

- Python 3.11 ou version compatible avec les dépendances du projet.
- Git.

### Clonage du dépôt

```bash
git clone <URL_DU_DEPOT>
cd <NOM_DU_DEPOT>
```

### Environnement virtuel

Sous Windows :

```bash
python -m venv .venv
.venv\Scripts\activate
```

Sous Linux :

```bash
python -m venv .venv
source .venv/bin/activate
```

### Installation des dépendances

```bash
pip install -r requirements.txt
```

### Génération des clés et du registre

```bash
python setup_keys.py
```

Cette commande génère les clés expérimentales et le registre signé.

Les clés privées présentes dans `keys/` sont des clés de démonstration utilisées exclusivement par les serveurs locaux et les scripts expérimentaux. Elles sont volontairement conservées dans ce dépôt afin de permettre la reproduction des expériences.

Elles ne doivent jamais être réutilisées dans un environnement réel ou considérées comme des secrets protégés.

### Exécution des tests

```bash
python -m pytest tests
```

### Exécution de l'expérience sans défense

```bash
python run_experiments.py --n 1000 --seed 1234
```

### Exécution de l'expérience avec défense

```bash
python run_defense.py --n 1000 --seed 1234
```

## 10. Limites

Plusieurs limites doivent être prises en compte dans l'interprétation des résultats :

- L'expérimentation utilise deux serveurs MCP locaux et un seul outil simulé.
- Les résultats dépendent des politiques de sélection et des scénarios d'attaque implémentés.
- Les tests fonctionnels ne couvrent pas toutes les formes possibles d'usurpation ou de rejeu.
- Une signature valide prouve que la définition a été signée par la clé privée correspondante et qu'elle n'a pas été modifiée. Elle ne prouve pas que le comportement de l'outil est sûr.
- Le registre de confiance repose sur une distribution préalable de la clé publique d'administration.
- Le mécanisme étudié ne remplace pas les contrôles de sécurité nécessaires à l'exécution des outils.

Le prototype vise à évaluer une approche d'authentification des annonces MCP, et non à garantir la sécurité complète des outils ou des serveurs.

## 11. Références

- MCP, documentation officielle : https://modelcontextprotocol.io/
- RFC 8785, JSON Canonicalization Scheme (JCS) : https://www.rfc-editor.org/rfc/rfc8785
- NIST FIPS 186-5, Digital Signature Standard : https://csrc.nist.gov/pubs/fips/186-5/final
