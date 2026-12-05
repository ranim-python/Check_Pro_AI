"""
Check Pro AI - interface Tkinter
Code de la partie logique = celui du notebook (verifier_lien + check_pro).

Installation :  pip install groq requests
Lancement   :   python check_pro_app.py
"""
import os
import time
import queue
import threading
import tkinter as tk
from tkinter import ttk, scrolledtext, messagebox, simpledialog

import requests
from groq import Groq

# ======================================================================
# 1) LOGIQUE  (ton code du notebook)
# ======================================================================
HEADERS = {}
client = None

# ⚠️ Remplace par TON texte complet du prompt (il était coupé dans ta capture)
SYSTEM_PROMPT = (
    "Tu es Check Pro AI, assistant de cybersécurité. "
    "On te donne le résultat VirusTotal d'un lien. "
    "Explique simplement le niveau de risque (faible, moyen, élevé), "
    "pourquoi, et donne 2 ou 3 conseils pratiques. "
    "Commence par 'Niveau de risque : ...'."
)
def verifier_lien(url):
    r = requests.post("https://www.virustotal.com/api/v3/urls",
                      headers=HEADERS, data={"url": url}, timeout=20)
    r.raise_for_status()
    analyse_id = r.json()["data"]["id"]
    for _ in range(20):
        time.sleep(3)
        try:
            a = requests.get(f"https://www.virustotal.com/api/v3/analyses/{analyse_id}",
                             headers=HEADERS, timeout=20)
            a.raise_for_status()
        except requests.exceptions.RequestException:
            continue
        attrs = a.json()["data"]["attributes"]
        if attrs["status"] == "completed":
            return attrs["stats"]
    return None
def expliquer(url, stats):
    reponse = client.chat.completions.create(
        model="openai/gpt-oss-120b",
        messages=[
            {"role": "system", "content": SYSTEM_PROMPT},
            {"role": "user", "content": f"Lien : {url}\nRésultat VirusTotal : {stats}"},
        ],
    )
    return reponse.choices[0].message.content
def check_pro(url):
    """Retourne (stats, explication). stats = None si l'analyse n'a pas fini."""
    stats = verifier_lien(url)
    if stats is None:
        return None, "Analyse non terminée, réessayez."
    return stats, expliquer(url, stats)
# ======================================================================
# 2) INTERFACE TKINTER
# ======================================================================
class CheckProApp(tk.Tk):
    def __init__(self):
        super().__init__()
        self.title("Projet IRS")
        self.geometry("760x600")
        self.minsize(620, 480)
        self.q = queue.Queue()
        # --- titre
        ttk.Label(self, text="🛡️ Projet check pro",
                  font=("Segoe UI", 22, "bold")).pack(pady=(16, 2))
        ttk.Label(self, text="Vérifie si un lien est dangereux avant de cliquer",
                  foreground="gray").pack()

        # --- champ lien + bouton
        ligne = ttk.Frame(self)
        ligne.pack(fill="x", padx=16, pady=16)
        self.entry = ttk.Entry(ligne, font=("Segoe UI", 11))
        self.entry.pack(side="left", fill="x", expand=True, ipady=4)
        self.entry.bind("<Return>", lambda e: self.analyser())
        self.entry.focus()
        self.btn = ttk.Button(ligne, text="🔍 Analyser", command=self.analyser)
        self.btn.pack(side="left", padx=(8, 0), ipady=3)
        # --- verdict (grand texte coloré)
        self.verdict = ttk.Label(self, text="", font=("Segoe UI", 15, "bold"))
        self.verdict.pack(pady=(0, 4))
        self.chiffres = ttk.Label(self, text="", foreground="gray")
        self.chiffres.pack()
        # --- zone d'explication de l'IA
        ttk.Label(self, text="Explication de l'assistant :").pack(anchor="w", padx=16, pady=(12, 2))
        self.sortie = scrolledtext.ScrolledText(self, wrap="word", font=("Segoe UI", 10),
                                                state="disabled", height=14)
        self.sortie.pack(fill="both", expand=True, padx=16, pady=(0, 8))

        ttk.Button(self, text="🧹 Effacer", command=self.effacer).pack(pady=(0, 14))

        self.after(100, self.lire_queue)
    # ---- thread : garde la fenêtre fluide pendant l'analyse
    def lire_queue(self):
        try:
            while True:
                fonction, resultat, erreur = self.q.get_nowait()
                fonction(resultat, erreur)
        except queue.Empty:
            pass
        self.after(100, self.lire_queue)
    def analyser(self):
        url = self.entry.get().strip()
        if not url.lower().startswith(("http://", "https://")):
            messagebox.showwarning("Lien invalide",
                                   "Le lien doit commencer par http:// ou https://")
            return
        self.btn.config(state="disabled")
        self.verdict.config(text="⏳ Analyse en cours...", foreground="gray")
        self.chiffres.config(text="")
        self.ecrire("")
        def travail():
            try:
                self.q.put((self.fin_analyse, check_pro(url), None))
            except Exception as e:
                self.q.put((self.fin_analyse, None, e))

        threading.Thread(target=travail, daemon=True).start()
    def fin_analyse(self, resultat, erreur):
        self.btn.config(state="normal")
        if erreur:
            self.verdict.config(text="❌ Erreur", foreground="red")
            self.ecrire(str(erreur))
            return
        stats, explication = resultat
        if stats is None:
            self.verdict.config(text="❓ Analyse non terminée", foreground="orange")
        elif stats.get("malicious", 0) > 0:
            self.verdict.config(text="⛔ Lien DANGEREUX", foreground="red")
        elif stats.get("suspicious", 0) > 0:
            self.verdict.config(text="⚠️ Lien SUSPECT", foreground="orange")
        else:
            self.verdict.config(text="✅ Aucun danger détecté", foreground="green")

        if stats:
            self.chiffres.config(
                text=f"malicious: {stats.get('malicious', 0)}   |   "
                     f"suspicious: {stats.get('suspicious', 0)}   |   "
                     f"harmless: {stats.get('harmless', 0)}   |   "
                     f"undetected: {stats.get('undetected', 0)}")
        self.ecrire(explication.replace("**", ""))
    def ecrire(self, texte):
        self.sortie.config(state="normal")
        self.sortie.delete("1.0", "end")
        self.sortie.insert("end", texte)
        self.sortie.config(state="disabled")
    def effacer(self):
        self.entry.delete(0, "end")
        self.verdict.config(text="")
        self.chiffres.config(text="")
        self.ecrire("")
def charger_cles(racine):
    """Lit les clés dans les variables d'environnement, sinon les demande."""
    global client
    vt = os.environ.get("VT_API_KEY") or simpledialog.askstring(
        "Clé VirusTotal", "Colle ta clé VirusTotal :", show="*", parent=racine)
    gq = os.environ.get("GROQ_API_KEY") or simpledialog.askstring(
        "Clé Groq", "Colle ta clé Groq :", show="*", parent=racine)
    if not vt or not gq:
        messagebox.showerror("Clés manquantes", "Les 2 clés sont obligatoires.")
        racine.destroy()
        raise SystemExit
    HEADERS["x-apikey"] = vt
    client = Groq(api_key=gq)
if __name__ == "__main__":
    app = CheckProApp()
    charger_cles(app)
    app.mainloop()