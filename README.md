# SOC Pipeline — SSH Threat Detection

Pipeline de détection de menaces SSH simulant les fonctions d'un Security Operations Center (SOC).  
Conçu comme un projet pédagogique reproduisant les étapes d'un vrai pipeline SIEM (Splunk, Microsoft Sentinel) : ingestion → normalisation → détection → alerting → visualisation.

---

## Objectif du projet

Simuler un environnement SOC complet en Python, capable de :

- **Générer** un fichier `auth.log` réaliste mêlant trafic SSH légitime et attaques simulées (brute force, credential stuffing)
- **Parser** ce fichier brut en un DataFrame structuré (timestamp, statut, IP, utilisateur, catégorie d'IP)
- **Détecter** les anomalies via quatre règles complémentaires : seuil fixe, z-score statistique, intrusion réussie, ciblage de comptes privilégiés
- **Alerter** en produisant des alertes JSON normalisées avec niveau de sévérité (CRITICAL / HIGH / MEDIUM)
- **Visualiser** les résultats dans un dashboard web interactif (Flask + Chart.js)

Ce projet illustre des concepts directement transposables à un PSOC professionnel : classification des IPs, règles de corrélation, enrichissement des événements, escalade par sévérité.

---

## Stack technique

| Composant | Technologie |
|-----------|-------------|
| Backend   | Python 3.10+, Flask |
| Analyse   | pandas, scipy |
| Frontend  | HTML/CSS/JS vanilla, Chart.js |
| Templating | Jinja2 (Flask) |
| Format de sortie | JSON (alertes), CSV (logs parsés) |

---

## Installation des dépendances

```bash
pip install flask pandas scipy
```

> Aucune base de données ni configuration externe requise. Tous les répertoires (`data/`, `reports/`) sont créés automatiquement au premier lancement.

---

## Arborescence

```
soc-pipeline/
│
├── data/                        # Généré automatiquement au lancement
│   ├── auth.log                 # Logs SSH synthétiques (généré par generator.py)
│   └── parsed.csv               # Logs parsés en CSV (optionnel, généré par parser.py)
│
├── reports/                     # Généré automatiquement au lancement
│   └── alerts.json              # Alertes JSON produites par le pipeline
│
└── src/
    ├── static/
    │   ├── dashboard.js         # Logique JS du dashboard (fetch, Chart.js, filtres)
    │   └── style.css            # Feuille de style (thème SOC dark — variables CSS)
    │
    ├── templates/
    │   ├── dashboard.html       # Template principal Jinja2 (inclut les 4 sous-templates)
    │   ├── topbar.html          # Barre de navigation : logo, statut serveur, bouton run
    │   ├── kpis.html            # 5 cartes KPI (événements, Critical, High, Medium, IPs)
    │   ├── charts.html          # Timeline par minute + donut de sévérités (Chart.js)
    │   └── table.html           # Tableau des alertes avec filtres par sévérité
    │
    ├── generator.py             # Génération des logs SSH synthétiques
    ├── parser.py                # Parsing regex + enrichissement IP → DataFrame pandas
    ├── detector.py              # 4 règles de détection (standalone, sans Flask)
    ├── alerter.py               # Détection + formatage JSON des alertes + timeline
    └── server.py                # Serveur Flask : routes GET / et POST /run
```

---

## Description des modules Python

### `generator.py`
Génère un fichier `auth.log` synthétique reproduisant le format syslog OpenSSH.  
Mélange du trafic légitime (IPs internes, 98 % de succès) et d'une campagne d'attaque simulée (IPs externes, intervalles irréguliers, 2 % de succès).  
Expose également la fonction `classify_ip()` réutilisée dans tout le pipeline.

### `parser.py`
Lit le fichier `auth.log` ligne par ligne via une expression régulière, extrait les 4 champs clés (timestamp, statut, utilisateur, IP), enrichit chaque événement avec sa classification d'IP, et retourne un `DataFrame` pandas prêt à l'analyse.

### `detector.py`
Module de détection autonome (sans Flask) — utile pour tester les règles en CLI.  
Implémente les 4 règles et affiche les résultats formatés en console.

### `alerter.py`
Cœur du pipeline d'alerting : applique les 4 règles de détection, formate chaque détection en alerte JSON normalisée avec identifiant unique, sévérité et détail lisible.  
Expose aussi `build_timeline()` pour agréger les événements par minute (utilisé par le graphique).

### `server.py`
Serveur Flask léger jouant le rôle de connecteur d'orchestration.  
Expose deux routes : `GET /` (dashboard HTML) et `POST /run` (exécution du pipeline complet → réponse JSON consommée par le JavaScript du dashboard).

---

## Lancement

```bash
# Depuis le répertoire soc-pipeline/
python src/server.py
```

Ouvrir ensuite dans le navigateur :

```
http://localhost:5000
```

Cliquer sur **Lancer l'analyse** pour déclencher le pipeline complet.

---

## Règles de détection

| ID | Règle | Méthode | Sévérité | Correspondance MITRE |
|----|-------|---------|----------|----------------------|
| 1A | Brute force seuil fixe | Threshold (≥ 10 échecs) | HIGH | T1110.001 |
| 1B | Brute force anomalie statistique | Z-score (≥ 2.0) | MEDIUM | T1110.001 |
| 2  | Intrusion réussie depuis l'extérieur | Threshold | CRITICAL | T1078 |
| 3  | Ciblage de comptes privilégiés | Threshold | HIGH | T1078.001 |

---

## Conventions de code

Le projet respecte les standards **PEP 8** (mise en forme du code) et **PEP 257** (documentation).

Chaque module, fonction et constante est documenté avec une docstring. Cela permet notamment d'utiliser la commande native `help()` de Python directement dans un terminal :

```python
>>> import generator
>>> help(generator.classify_ip)
```

Les commentaires inline expliquent le **pourquoi** (décision de conception, logique sécurité) plutôt que le quoi.

---

## Pistes d'amélioration

- Remplacer la génération synthétique par l'ingestion d'un vrai `auth.log`
- Ajouter un enrichissement CTI des IPs via l'API AbuseIPDB ou VirusTotal
- Persister les alertes dans une base SQLite pour l'historisation
- Ajouter une règle de détection temporelle (sliding window)
- Remplacer Flask par FastAPI pour une API REST plus robuste en production
