"""
Serveur Flask du pipeline SOC — API REST et service du dashboard HTML.

Exposer deux routes HTTP permettant d'interagir avec le pipeline depuis
un navigateur :

* ``GET /``    — Servir le dashboard HTML (``templates/dashboard.html``).
* ``POST /run``— Déclencher le pipeline complet et retourner les résultats
  en JSON (génération → parsing → détection → timeline).

Ce serveur joue le rôle d'un **connecteur d'orchestration** léger :
il colle les différents modules du pipeline et expose leurs résultats
de manière consommable par une interface web. Dans un contexte SOC réel,
cette couche serait remplacée par une API REST (FastAPI, Gunicorn) ou
un bus d'événements (Kafka, Azure Event Hub).

Lancer depuis le répertoire ``soc-pipeline/`` ::

    python src/server.py

Ouvrir dans le navigateur ::

    http://localhost:5000
"""

import json
import os
import sys
from datetime import datetime

from flask import Flask, jsonify, render_template

# Ajouter le répertoire ``src/`` au path Python pour permettre
# les imports relatifs des modules du pipeline.
sys.path.insert(0, os.path.dirname(__file__))

from generator import generate_ssh_logs
from parser    import parse_auth_log
from alerter   import run_detection, build_timeline

# Indiquer à Flask que les templates se trouvent dans ``src/templates/``
# (organisation non standard — le dossier par défaut serait à la racine).
app = Flask(__name__, template_folder="templates", static_folder="static")


@app.route("/")
def index():
    """Servir le dashboard HTML principal.

    Retourner le template ``dashboard.html`` rendu par Jinja2.
    La page est statique au chargement ; les données sont peuplées
    dynamiquement via l'appel AJAX vers ``/run``.

    Returns
    -------
    flask.Response
        Réponse HTTP 200 contenant le HTML du dashboard.
    """
    return render_template("dashboard.html")


@app.route("/run", methods=["POST"])
def run_pipeline():
    """Exécuter le pipeline SOC complet et retourner les résultats en JSON.

    Déclencher séquentiellement les quatre étapes du pipeline :
    génération des logs → parsing → détection → construction de la timeline.
    Calculer les statistiques globales (KPIs) et sauvegarder les alertes
    dans ``reports/alerts.json`` pour archivage.

    Retourner une réponse JSON structurée consommable par le dashboard :

    .. code-block:: json

        {
            "ok":       true,
            "stats":    { "total_events": int, "critical": int, ... },
            "alerts":   [ { "id": str, "severity": str, ... }, ... ],
            "timeline": [ { "minute": str, "Failed": int, ... }, ... ]
        }

    Returns
    -------
    flask.Response
        JSON avec ``ok: true`` et les données si le pipeline réussit.
        JSON avec ``ok: false`` et ``error: str`` (HTTP 500) en cas d'échec.

    Notes
    -----
    Les répertoires ``data/`` et ``reports/`` sont créés automatiquement
    s'ils n'existent pas, ce qui permet un premier lancement sans
    configuration préalable.
    """
    try:
        os.makedirs("data",    exist_ok=True)
        os.makedirs("reports", exist_ok=True)

        # Exécuter le pipeline dans l'ordre
        generate_ssh_logs()
        df       = parse_auth_log("data/auth.log")
        alerts   = run_detection(df)
        timeline = build_timeline(df)

        # Calculer les KPIs pour les widgets du dashboard
        stats = {
            "total_events": len(df),
            "ext_ips":      int(df[df["ip_type"] == "external"]["ip"].nunique()),
            "total_alerts": len(alerts),
            "critical":     sum(1 for a in alerts if a["severity"] == "CRITICAL"),
            "high":         sum(1 for a in alerts if a["severity"] == "HIGH"),
            "medium":       sum(1 for a in alerts if a["severity"] == "MEDIUM"),
            "ran_at":       datetime.now().strftime("%d/%m/%Y %H:%M:%S"),
        }

        # Archiver les alertes pour traçabilité (équivalent d'un log d'incidents)
        with open("reports/alerts.json", "w", encoding="utf-8") as f:
            json.dump(alerts, f, ensure_ascii=False, indent=2)

        return jsonify({"ok": True, "stats": stats, "alerts": alerts, "timeline": timeline})

    except Exception as e:
        return jsonify({"ok": False, "error": str(e)}), 500


if __name__ == "__main__":
    # Forcer le CWD à ``soc-pipeline/`` pour que les répertoires ``data/``
    # et ``reports/`` soient créés au bon endroit relatif au projet.
    os.chdir(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    print("[*] SOC Pipeline — serveur Flask")
    print("[*] Ouvre http://localhost:5000 dans ton navigateur")
    print("[*] Ctrl+C pour arrêter\n")
    app.run(debug=False, port=5000)