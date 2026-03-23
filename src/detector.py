"""
Moteur de détection des menaces SSH par règles et analyse statistique.

Implémenter quatre règles de détection complémentaires inspirées des
analytics de Microsoft Sentinel et des use cases MITRE ATT&CK :

* **Règle 1A** — Brute force par seuil fixe (T1110.001) :
  comptage simple des échecs par IP externe, déclenchement dès qu'un
  seuil absolu est dépassé. Rapide à implémenter, mais sensible aux
  faux positifs si le seuil est mal calibré.

* **Règle 1B** — Brute force par z-score (approche comportementale) :
  détecter les IPs statistiquement anormales par rapport au reste du
  trafic. Plus robuste face aux attaques lentes (« low-and-slow »)
  qui restent sous le seuil fixe.

* **Règle 2** — Intrusion réussie depuis l'extérieur (CRITIQUE) :
  toute connexion ``Accepted`` depuis une IP externe est considérée
  comme une compromission potentielle — priorité maximale SOC.

* **Règle 3** — Ciblage de comptes privilégiés :
  focus sur les tentatives visant ``root`` et ``admin``,
  indépendamment du volume global (T1078.001).
"""

import pandas as pd
from scipy import stats

from generator import generate_ssh_logs
from parser    import parse_auth_log

# ---------------------------------------------------------------------------
# Paramètres de détection — à externaliser dans un fichier de configuration
# pour permettre l'ajustement sans modification du code (bonne pratique SOC)
# ---------------------------------------------------------------------------

# Nombre minimal d'échecs SSH depuis une IP externe pour déclencher une alerte
# brute force (règle 1A). Dans Sentinel, ce paramètre serait un threshold
# dans le corps de la requête KQL Scheduled Alert.
THRESHOLD_BRUTE_FORCE = 10

# Écart-type minimal (z-score) pour qualifier une IP d'anomalie statistique
# (règle 1B). Un z-score ≥ 2.0 correspond approximativement au percentile 97.7.
THRESHOLD_ZSCORE = 2.0

# Liste des comptes à surveiller en priorité (règle 3).
# Tout ciblage de ces comptes depuis l'extérieur est une IOC forte.
PRIVILEGED_ACCOUNTS = ["root", "admin"]


def build_dataframe():
    """Générer les logs SSH puis les parser en DataFrame.

    Enchaîner la génération synthétique (``generate_ssh_logs``) et le
    parsing (``parse_auth_log``) pour produire un DataFrame en mémoire
    prêt à être analysé par les règles de détection.

    Returns
    -------
    pandas.DataFrame
        DataFrame structuré tel que retourné par ``parse_auth_log``.
    """
    generate_ssh_logs()
    return parse_auth_log("data/auth.log")


def detect_brute_force_threshold(df):
    """Détecter les IP externes dépassant le seuil d'échecs SSH (règle 1A).

    Compter les événements ``Failed`` par IP externe et retourner les IP
    dont le nombre d'échecs est supérieur ou égal à ``THRESHOLD_BRUTE_FORCE``.

    Correspondance MITRE ATT&CK : T1110.001 — Password Guessing.
    Correspondance Sentinel : « Failed SSH brute force attack » (Scheduled).

    Parameters
    ----------
    df : pandas.DataFrame
        DataFrame parsé contenant au minimum les colonnes
        ``status``, ``ip_type`` et ``ip``.

    Returns
    -------
    pandas.DataFrame
        DataFrame des IP en alerte avec les colonnes :
        ``ip``, ``fail_count``, ``rule``, ``method``.
        Retourne un DataFrame vide si aucune IP ne dépasse le seuil.
    """
    failed = df[(df["status"] == "Failed") & (df["ip_type"] == "external")]
    counts = failed.groupby("ip").size().reset_index(name="fail_count")
    alerts = counts[counts["fail_count"] >= THRESHOLD_BRUTE_FORCE].copy()
    alerts["rule"]   = "brute_force"
    alerts["method"] = "threshold"
    return alerts


def detect_brute_force_zscore(df):
    """Détecter les IP anormales par analyse statistique z-score (règle 1B).

    Calculer le z-score du nombre d'échecs SSH par IP externe et signaler
    les IP dont le score dépasse ``THRESHOLD_ZSCORE``. Cette méthode
    complémente la règle 1A en détectant les attaques lentes (low-and-slow)
    qui restent sous le seuil absolu mais sont statistiquement aberrantes.

    Parameters
    ----------
    df : pandas.DataFrame
        DataFrame parsé (mêmes colonnes requises que pour la règle 1A).

    Returns
    -------
    pandas.DataFrame
        DataFrame des IP anormales avec les colonnes :
        ``ip``, ``fail_count``, ``zscore``, ``rule``, ``method``.
        Retourne un DataFrame vide si moins de 2 IP sont présentes
        (z-score non calculable sur un seul point).
    """
    failed = df[(df["status"] == "Failed") & (df["ip_type"] == "external")]
    counts = failed.groupby("ip").size().reset_index(name="fail_count")

    # Le z-score nécessite au minimum 2 points de données
    if len(counts) < 2:
        return pd.DataFrame()

    counts["zscore"] = stats.zscore(counts["fail_count"])
    alerts = counts[counts["zscore"] >= THRESHOLD_ZSCORE].copy()
    alerts["rule"]   = "brute_force"
    alerts["method"] = "zscore"
    return alerts


def detect_successful_external_login(df):
    """Détecter les connexions SSH réussies depuis une IP externe (règle 2 — CRITIQUE).

    Toute connexion ``Accepted`` depuis une IP classifiée ``external`` est
    considérée comme une compromission potentielle. Dans un SOC, cette règle
    déclenche une escalade immédiate vers le niveau N2/N3 sans attendre
    de corrélation supplémentaire.

    Dédupliquer les paires (ip, user) pour éviter les doublons d'alerte
    sur des sessions répétées.

    Parameters
    ----------
    df : pandas.DataFrame
        DataFrame parsé contenant au minimum les colonnes
        ``status``, ``ip_type``, ``ip``, ``user`` et ``timestamp``.

    Returns
    -------
    pandas.DataFrame
        DataFrame des intrusions avec les colonnes :
        ``ip``, ``user``, ``timestamp``, ``rule``, ``method``.
        Retourne un DataFrame vide si aucune intrusion n'est détectée.
    """
    intrusions = df[(df["status"] == "Accepted") & (df["ip_type"] == "external")].copy()
    intrusions = intrusions[["ip", "user", "timestamp"]].drop_duplicates(subset=["ip", "user"])
    intrusions["rule"]   = "external_login_success"
    intrusions["method"] = "threshold"
    return intrusions


def detect_privileged_account_targeting(df):
    """Détecter le ciblage de comptes privilégiés depuis l'extérieur (règle 3).

    Agréger les tentatives SSH (succès et échecs) visant les comptes de
    ``PRIVILEGED_ACCOUNTS`` depuis des IPs externes. Même un faible volume
    de tentatives sur ``root`` ou ``admin`` constitue un signal d'alerte,
    car ces comptes sont des cibles prioritaires des attaquants.

    Correspondance MITRE ATT&CK : T1078.001 — Valid Accounts: Default Accounts.

    Parameters
    ----------
    df : pandas.DataFrame
        DataFrame parsé contenant au minimum les colonnes
        ``ip_type``, ``user``, ``ip``.

    Returns
    -------
    pandas.DataFrame
        DataFrame des ciblages avec les colonnes :
        ``ip``, ``user``, ``attempt_count``, ``rule``, ``method``.
    """
    targeting = df[(df["ip_type"] == "external") & (df["user"].isin(PRIVILEGED_ACCOUNTS))]
    counts    = targeting.groupby(["ip", "user"]).size().reset_index(name="attempt_count")
    counts["rule"]   = "privileged_targeting"
    counts["method"] = "threshold"
    return counts


def run_detection():
    """Exécuter le pipeline complet de détection et afficher les résultats.

    Enchaîner la génération des logs, le parsing, puis appliquer les quatre
    règles de détection. Afficher un résumé console pour chaque règle et
    retourner les résultats sous forme de dictionnaire pour un usage
    programmatique (ex. : export JSON, intégration avec ``alerter.py``).

    Returns
    -------
    dict
        Dictionnaire avec les clés :
        ``brute_force_threshold``, ``brute_force_zscore``,
        ``intrusions``, ``targeting``.
        Chaque valeur est un ``pandas.DataFrame``.
    """
    print("\n[*] Génération + parsing des logs...")
    df = build_dataframe()
    print(f"[+] {len(df)} événements chargés\n")

    bf_t = detect_brute_force_threshold(df)
    print(f"[RÈGLE 1A - Brute Force / seuil fixe]  → {len(bf_t)} IP(s)")
    if not bf_t.empty:
        print(bf_t.to_string(index=False))

    bf_z = detect_brute_force_zscore(df)
    print(f"\n[RÈGLE 1B - Brute Force / z-score]  → {len(bf_z)} IP(s)")
    if not bf_z.empty:
        print(bf_z.to_string(index=False))

    intr = detect_successful_external_login(df)
    print(f"\n[RÈGLE 2 - Intrusion réussie]  ← CRITIQUE  → {len(intr)} connexion(s)")
    if not intr.empty:
        print(intr.to_string(index=False))

    targ = detect_privileged_account_targeting(df)
    print(f"\n[RÈGLE 3 - Ciblage comptes privilégiés]  → {len(targ)} combinaison(s)")
    if not targ.empty:
        print(targ.to_string(index=False))

    print("\n[✓] Détection terminée.")
    return {
        "brute_force_threshold": bf_t,
        "brute_force_zscore":    bf_z,
        "intrusions":            intr,
        "targeting":             targ,
    }


if __name__ == "__main__":
    run_detection()