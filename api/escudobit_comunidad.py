#!/usr/bin/env python3
"""
Avisos compartidos entre usuarios de TuEscudo.

Cuando la app detecta un mensaje de estafa (o la persona lo marca como estafa), envía SOLO:
  - la web del enlace (p. ej. "correos-entrega-pago.com"), y/o
  - una "huella" del texto: un código sacado del texto sin números ni enlaces, del que no se puede
    volver a leer el mensaje, pero que sirve para reconocer el mismo SMS falso en otros móviles.
Nunca el mensaje, ni el remitente, ni el número de teléfono. La IP no se guarda.

Cuando varios móviles distintos (UMBRAL, 3 por defecto) avisan de lo mismo en 24 horas, entra en la
"lista de la comunidad", que descargan todas las apps y usa el AdGuard del servidor. Cada aviso
caduca a los DIAS_VIGENCIA días. Si la gente lo marca como "de verdad", deja de bloquearse.
Las webs oficiales y populares (lista blanca de TuEscudo) no se pueden bloquear nunca así.

Sin dependencias: solo la biblioteca estándar de Python 3.
"""

import hashlib
import json
import os
import re
import secrets
import tempfile
import threading
import time

# Plataformas donde cualquiera publica: nunca se bloquean enteras (igual que en la app).
NEVER_BLOCK = {
    "blogspot.com", "weebly.com", "firebaseapp.com", "web.app", "netlify.app", "vercel.app",
    "github.io", "pages.dev", "workers.dev", "google.com", "sites.google.com", "docs.google.com",
    "wixsite.com", "000webhostapp.com", "godaddysites.com", "square.site", "webflow.io", "glitch.me",
    "r2.dev", "ipfs.io", "dropbox.com", "forms.gle", "linktr.ee", "amazonaws.com",
    "azurewebsites.net", "herokuapp.com", "wordpress.com", "canva.site", "notion.site",
    "translate.goog", "microsoft.com", "live.com", "sharepoint.com", "1drv.ms", "bit.ly", "t.co",
    "whatsapp.com", "wa.me", "apple.com", "icloud.com", "facebook.com", "instagram.com",
}
# Terminaciones de organismos públicos: nunca.
PROTECTED_ENDINGS = (".gob.es", ".gov", ".edu", ".mil", ".europa.eu")

DOMAIN = re.compile(r"^(?=.{4,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?:[a-z]{2,63}|xn--[a-z0-9-]{1,59})$")
HEX32 = re.compile(r"^[0-9a-f]{32}$")


def clean_domain(value):
    """Web en minúsculas y sin "www.", o None si no es una web válida."""
    if not isinstance(value, str):
        return None
    d = value.strip().lower().rstrip(".")
    if d.startswith("www."):
        d = d[4:]
    return d if DOMAIN.match(d) else None


def valid_hex(value):
    return isinstance(value, str) and bool(HEX32.match(value))


def parse_whitelist(text):
    """Webs oficiales y populares de la lista blanca de TuEscudo ("[sección]" y líneas "web|nombre")."""
    result = set()
    section = ""
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("[") and line.endswith("]"):
            section = line[1:-1].lower()
        elif section in ("official", "popular") and "|" in line:
            d = clean_domain(line.split("|", 1)[0])
            if d:
                result.add(d)
    return result


class Protected:
    """¿Se puede bloquear esta web? Nunca las oficiales, sus subdominios, sus "padres" ni las plataformas."""

    def __init__(self, official=()):
        self.set(official)

    def set(self, official):
        official = set(official)
        parents = set()
        for o in official | NEVER_BLOCK:
            parts = o.split(".")
            for i in range(1, len(parts) - 1):
                parents.add(".".join(parts[i:]))
        self.official = official
        self.parents = parents

    def __contains__(self, domain):
        # Las plataformas, solo enteras: "correos-pago.web.app" sí se puede bloquear, "web.app" no.
        if domain in NEVER_BLOCK or domain in self.parents:
            return True
        if domain.endswith(PROTECTED_ENDINGS) or "." + domain in PROTECTED_ENDINGS:
            return True
        parts = domain.split(".")
        return any(".".join(parts[i:]) in self.official for i in range(len(parts) - 1))


class Window:
    """Como mucho N peticiones por clave en una ventana de tiempo (la memoria no crece sin fin)."""

    def __init__(self, limit, seconds):
        self.limit = limit
        self.seconds = seconds
        self.hits = {}
        self.lock = threading.Lock()

    def allow(self, key, now=None):
        now = now if now is not None else time.time()
        with self.lock:
            if len(self.hits) > 20000:
                self.hits = {k: v for k, v in self.hits.items() if v and now - v[-1] < self.seconds}
            recent = [t for t in self.hits.get(key, []) if now - t < self.seconds]
            ok = len(recent) < self.limit
            if ok:
                recent.append(now)
            self.hits[key] = recent
            return ok


class Community:
    """
    Votos por web ("d:web") y por huella ("h:código"). Cada voto es de un móvil (identificador anónimo
    de la app, que aquí se guarda solo como resumen con sal: no se puede relacionar con nada).
    """

    MAX_ITEMS = 50000

    def __init__(self, path, threshold=3, window=86400, keep_days=15, protected=None):
        self.path = path
        self.threshold = threshold
        self.window = window
        self.keep = keep_days * 86400
        self.protected = protected if protected is not None else Protected()
        self.lock = threading.Lock()
        try:
            with open(path, encoding="utf-8") as f:
                data = json.load(f)
        except (FileNotFoundError, json.JSONDecodeError, TypeError):
            data = {}
        self.salt = data.get("sal") or secrets.token_hex(16)
        self.items = data.get("items") or {}

    def device(self, raw_id):
        return hashlib.sha256((self.salt + raw_id).encode()).hexdigest()[:16]

    def vote(self, key, raw_id, scam, now=None):
        """Apunta el voto. Devuelve True si la lista publicada ha cambiado."""
        now = now if now is not None else time.time()
        dev = self.device(raw_id)
        with self.lock:
            before = self._listed_keys(now)
            item = self.items.get(key)
            if item is None:
                if len(self.items) >= self.MAX_ITEMS:
                    self._prune(now)
                    if len(self.items) >= self.MAX_ITEMS:
                        return False
                item = self.items[key] = {"si": {}, "no": {}, "desde": None}
            mine, other = ("si", "no") if scam else ("no", "si")
            item[other].pop(dev, None)  # Cambiar de opinión sustituye el voto anterior.
            item[mine][dev] = int(now)
            if scam:
                recent = sum(1 for t in item["si"].values() if now - t < self.window)
                if recent >= self.threshold:
                    item["desde"] = int(now)
            self._save()
            return self._listed_keys(now) != before

    def _is_listed(self, key, item, now):
        if item.get("desde") is None or now - item["desde"] >= self.keep:
            return False
        if len(item["si"]) <= 2 * len(item["no"]):
            return False
        return not (key.startswith("d:") and key[2:] in self.protected)

    def _listed_keys(self, now):
        return {k for k, v in self.items.items() if self._is_listed(k, v, now)}

    def listed(self, now=None):
        """(webs, huellas) que se bloquean ahora, ordenadas."""
        now = now if now is not None else time.time()
        with self.lock:
            keys = sorted(self._listed_keys(now))
        return [k[2:] for k in keys if k.startswith("d:")], [k[2:] for k in keys if k.startswith("h:")]

    def prune(self, now=None):
        with self.lock:
            self._prune(now if now is not None else time.time())
            self._save()

    def _prune(self, now):
        for key in list(self.items):
            item = self.items[key]
            for side in ("si", "no"):
                item[side] = {d: t for d, t in item[side].items() if now - t < self.keep}
            if not item["si"] and not item["no"] and not self._is_listed(key, item, now):
                del self.items[key]

    def _save(self):
        directory = os.path.dirname(self.path) or "."
        os.makedirs(directory, exist_ok=True)
        fd, tmp = tempfile.mkstemp(dir=directory)
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump({"sal": self.salt, "items": self.items}, f)
        os.replace(tmp, self.path)


def render_app(domains, prints):
    """Lista para la app: secciones [webs] y [huellas]."""
    return "# Avisos de la comunidad de TuEscudo\n[webs]\n" + "".join(d + "\n" for d in domains) + \
        "[huellas]\n" + "".join(p + "\n" for p in prints)


def render_adguard(domains):
    """Lista para AdGuard Home (solo webs)."""
    # La última regla no bloquea nada real (.invalid no existe nunca): AdGuard no guarda listas sin reglas.
    return "! Avisos de la comunidad de TuEscudo\n" + "".join(f"||{d}^\n" for d in domains) + "||lista-comunidad-tuescudo.invalid^\n"


def handle_report(community, data, now=None):
    """
    Revisa y apunta un aviso que llega de la app: {"id", "voto": "estafa"|"real", "dominio"?, "huella"?}.
    Devuelve (código HTTP, respuesta, ¿ha cambiado la lista?).
    """
    if not isinstance(data, dict):
        return 400, {"error": "petición no válida"}, False
    raw_id = data.get("id")
    vote = data.get("voto")
    if not valid_hex(raw_id) or vote not in ("estafa", "real"):
        return 400, {"error": "petición no válida"}, False
    keys = []
    if data.get("dominio") is not None:
        d = clean_domain(data["dominio"])
        if d is None:
            return 400, {"error": "web no válida"}, False
        if d not in community.protected:
            keys.append("d:" + d)
    if data.get("huella") is not None:
        if not valid_hex(data["huella"]):
            return 400, {"error": "huella no válida"}, False
        keys.append("h:" + data["huella"])
    changed = False
    for key in keys:
        changed |= community.vote(key, raw_id, vote == "estafa", now)
    return 200, {"ok": True}, changed
