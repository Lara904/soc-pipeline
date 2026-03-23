"""
Convertir les détections brutes en alertes JSON normalisées et construire la timeline.

Ce module constitue la couche de **formatage et d'enrichissement** du pipeline SOC :
il reçoit un DataFrame d'événements, applique les règles de détection, puis
structure chaque détection en une alerte JSON homogène avec identifiant unique,
niveau de sévérité, horodatage et détail lisible par un analyste.

Dans un SIEM comme Microsoft Sentinel, cette étape correspond à la transformation
d'un ``SecurityAlert`` brut vers un ``Incident`` enrichi avec ses entités
(IP, compte, timestamp). Ce module peut être exécuté de façon autonome
(génère ``reports/alerts.json``) ou importé par ``server.py`` pour alimenter
le dashboard Flask en temps réel.

Utilisation autonome ::

    python alerter.py

Utilisation en tant que module ::

    from alerter import run_detection, build_timeline
"""

import json
import os
from datetime import datetime

from scipy import stats

from generator import generate_ssh_logs
from parser    import parse_auth_log

# ---------------------------------------------------------------------------
# Seuils de détection
# ---------------------------------------------------------------------------

# Nombre minimal d'échecs SSH depuis une IP externe (brute force — règle 1A)
THRESHOLD_BRUTE_FORCE = 10

# Seuil de z-score pour qualifier une IP d'anomalie statistique (règle 1B)
THRESHOLD_ZSCORE = 2.0

# Comptes à surveiller en priorité (règle 3 — ciblage de comptes privilégiés)
PRIVILEGED_ACCOUNTS = ["root", "admin"]


def build_dataframe():
    """Générer les logs SSH puis les parser en DataFrame.

    Enchaîner la génération synthétique et le parsing pour produire
    un DataFrame en mémoire, prêt à être analysé.

    Returns
    -------
    pandas.DataFrame
        DataFrame structuré tel que retourné par ``parse_auth_log``.
    """
    generate_ssh_logs()
    return parse_auth_log("data/auth.log")


def run_detection(df):
    """Appliquer les quatre règles de détection et retourner les alertes.

    Analyser le DataFrame d'événements selon quatre règles complémentaires
    et produire pour chacune une liste d'alertes structurées en dicts.
    Chaque alerte est identifiable de manière unique et contient tous les
    champs nécessaires à l'affichage dans le dashboard et à l'escalade SOC.

    Structure d'une alerte retournée ::

        {
            "id":        str,   # identifiant unique (préfixe + IP + user)
            "timestamp": str,   # ISO 8601
            "severity":  str,   # "CRITICAL" | "HIGH" | "MEDIUM"
            "rule":      str,   # nom de la règle déclenchée
            "method":    str,   # "threshold" ou "zscore"
            "ip":        str,   # IP source de l'attaque
            "detail":    str,   # message lisible pour l'analyste N1
            ...                 # champs additionnels selon la règle
        }

    Règles appliquées :

    * **1A** — Brute force seuil fixe → sévérité HIGH
    * **1B** — Brute force z-score   → sévérité MEDIUM
    * **2**  — Intrusion réussie     → sévérité CRITICAL
    * **3**  — Ciblage privilégié    → sévérité HIGH

    Parameters
    ----------
    df : pandas.DataFrame
        DataFrame parsé contenant les colonnes ``status``, ``ip_type``,
        ``ip``, ``user`` et ``timestamp``.

    Returns
    -------
    list[dict]
        Liste d'alertes, une par détection individuelle (non agrégée par règle).
        Retourne une liste vide si aucune anomalie n'est détectée.
    """
    alerts = []

    # ------------------------------------------------------------------
    # Règle 1A : brute force par seuil fixe
    # Isoler les échecs SSH provenant d'IPs externes, compter par IP,
    # alerter si le comptage dépasse le seuil absolu.
    # ------------------------------------------------------------------
    failed_ext = df[(df["status"] == "Failed") & (df["ip_type"] == "external")]
    counts     = failed_ext.groupby("ip").size().reset_index(name="fail_count")

    for _, row in counts[counts["fail_count"] >= THRESHOLD_BRUTE_FORCE].iterrows():
        alerts.append({
            "id":         f"BF-{row['ip'].replace('.', '')}",
            "timestamp":  datetime.now().isoformat(),
            "severity":   "HIGH",
            "rule":       "brute_force",
            "method":     "threshold",
            "ip":         row["ip"],
            "detail":     f"{row['fail_count']} échecs SSH (seuil={THRESHOLD_BRUTE_FORCE})",
            "fail_count": int(row["fail_count"]),
        })

    # ------------------------------------------------------------------
    # Règle 1B : brute force par z-score (anomalie statistique)
    # Calculer la distribution des échecs par IP et signaler les IP
    # statistiquement aberrantes, même si elles restent sous le seuil 1A.
    # ------------------------------------------------------------------
    if len(counts) >= 2:
        counts["zscore"] = stats.zscore(counts["fail_count"])
        for _, row in counts[counts["zscore"] >= THRESHOLD_ZSCORE].iterrows():
            alerts.append({
                "id":         f"ZS-{row['ip'].replace('.', '')}",
                "timestamp":  datetime.now().isoformat(),
                "severity":   "MEDIUM",
                "rule":       "brute_force_anomaly",
                "method":     "zscore",
                "ip":         row["ip"],
                "detail":     f"Z-score={row['zscore']:.2f} — anomalie statistique",
                "fail_count": int(row["fail_count"]),
                "zscore":     round(float(row["zscore"]), 3),
            })

    # ------------------------------------------------------------------
    # Règle 2 : intrusion réussie depuis l'extérieur (CRITIQUE)
    # Toute connexion ``Accepted`` depuis une IP externe est une
    # compromission potentielle — escalade immédiate requise.
    # ------------------------------------------------------------------
    intrusions = df[(df["status"] == "Accepted") & (df["ip_type"] == "external")]
    for _, row in intrusions.drop_duplicates(subset=["ip", "user"]).iterrows():
        alerts.append({
            "id":        f"INT-{row['ip'].replace('.', '')}-{row['user']}",
            "timestamp": row["timestamp"].isoformat(),
            "severity":  "CRITICAL",
            "rule":      "external_login_success",
            "method":    "threshold",
            "ip":        row["ip"],
            "user":      row["user"],
            "detail":    f"Connexion acceptée pour '{row['user']}' depuis IP externe",
        })

    # ------------------------------------------------------------------
    # Règle 3 : ciblage de comptes privilégiés
    # Agréger toutes les tentatives (succès + échecs) visant root/admin
    # depuis l'extérieur. Même un faible volume est un signal fort.
    # ------------------------------------------------------------------
    targeting = df[(df["ip_type"] == "external") & (df["user"].isin(PRIVILEGED_ACCOUNTS))]
    counts_t  = targeting.groupby(["ip", "user"]).size().reset_index(name="attempt_count")
    for _, row in counts_t.iterrows():
        alerts.append({
            "id":            f"PRIV-{row['ip'].replace('.', '')}-{row['user']}",
            "timestamp":     datetime.now().isoformat(),
            "severity":      "HIGH",
            "rule":          "privileged_targeting",
            "method":        "threshold",
            "ip":            row["ip"],
            "user":          row["user"],
            "detail":        f"{row['attempt_count']} tentatives sur le compte '{row['user']}'",
            "attempt_count": int(row["attempt_count"]),
        })

    return alerts


def build_timeline(df):
    """Agréger les événements externes par minute pour le graphique de timeline.

    Regrouper les événements SSH provenant d'IPs externes selon leur minute
    d'occurrence et leur statut (``Failed`` / ``Accepted``), afin de
    construire une série temporelle exploitable par le graphique Chart.js
    du dashboard.

    Parameters
    ----------
    df : pandas.DataFrame
        DataFrame parsé contenant les colonnes ``ip_type``,
        ``timestamp`` et ``status``.

    Returns
    -------
    list[dict]
        Liste de points temporels triés chronologiquement.
        Chaque dict a la forme ::

            {"minute": "HH:MM", "Failed": int, "Accepted": int}
    """
    ext         = df[df["ip_type"] == "external"].copy()
    ext["minute"] = ext["timestamp"].dt.strftime("%H:%M")
    tl          = ext.groupby(["minute", "status"]).size().reset_index(name="count")

    # Construire un dict intermédiaire {minute: {Failed: n, Accepted: n}}
    # pour faciliter le merge des deux statuts sur la même clé temporelle
    result = {}
    for _, row in tl.iterrows():
        m = row["minute"]
        if m not in result:
            result[m] = {"Failed": 0, "Accepted": 0}
        result[m][row["status"]] = int(row["count"])

    return [{"minute": k, **v} for k, v in sorted(result.items())]


def run():
    """Exécuter le pipeline autonome : générer les alertes et les sauvegarder.

    Point d'entrée lorsque le module est lancé directement (sans serveur Flask).
    Enchaîner la génération des données, la détection et la sauvegarde JSON
    dans ``reports/alerts.json``.

    Returns
    -------
    None
        Écrire le fichier ``reports/alerts.json`` sur disque
        et afficher un résumé en console.
    """
    os.makedirs("data",    exist_ok=True)
    os.makedirs("reports", exist_ok=True)

    print("\n[*] Génération + parsing...")
    df = build_dataframe()
    print(f"[+] {len(df)} événements chargés")

    print("[*] Détection en cours...")
    alerts = run_detection(df)
    print(f"[+] {len(alerts)} alertes générées")

    out = "reports/alerts.json"
    with open(out, "w", encoding="utf-8") as f:
        json.dump(alerts, f, ensure_ascii=False, indent=2)
    print(f"[+] Alertes sauvegardées → {out}")
    print("\n[✓] Terminé. Lancer server.py pour le dashboard interactif.")


if __name__ == "__main__":
    run()