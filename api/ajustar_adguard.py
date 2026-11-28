#!/usr/bin/env python3
"""Deja AdGuard Home del servidor como lo necesita TuEscudo. Se puede repetir sin miedo.

- Listas: AdGuard DNS filter + HaGeZi Pro (anuncios y rastreadores, pocos falsos positivos)
  + HaGeZi Threat Intelligence (estafas y virus) + la lista propia de webs de estafa
  + los avisos de la comunidad (webs de estafa que han avisado varios usuarios).
- Bloquea también el formulario de consentimiento de anuncios de Google y el rastreador Adjust (como NextDNS).
- DNS cifrado (DoH) para el escudo de la app: Caddy pone el HTTPS y se lo pasa por dentro.
- Privacidad: sin registro de consultas y con las IP anonimizadas. Solo quedan totales.

Uso: sudo python3 ajustar_adguard.py [/opt/AdGuardHome/AdGuardHome.yaml]
"""
import subprocess
import sys

import yaml

LISTS_URL = "https://kamikazeroot.github.io/escudobit-listas/v1/blacklist.txt"
COMMUNITY_URL = "http://127.0.0.1:8080/v1/comunidad-adguard.txt"
FILTERS = [
    ("AdGuard DNS filter", "https://adguardteam.github.io/HostlistsRegistry/assets/filter_1.txt"),
    ("HaGeZi Pro (anuncios y rastreadores)", "https://adguardteam.github.io/HostlistsRegistry/assets/filter_48.txt"),
    ("HaGeZi Threat Intelligence (estafas y virus)", "https://adguardteam.github.io/HostlistsRegistry/assets/filter_44.txt"),
    ("EscudoBit - webs de estafa", LISTS_URL),
    # Webs de estafa que han avisado varios usuarios de TuEscudo (la API la sirve por dentro de la máquina).
    ("TuEscudo - avisos de la comunidad", COMMUNITY_URL),
]
USER_RULES = [
    "||fundingchoicesmessages.google.com^",
    "||adjust.com^$important",  # $important gana a las excepciones de las listas; rastreador de campañas (HaGeZi lo deja pasar; NextDNS lo bloquea)
]


def adjust(cfg):
    """Cambia la configuración en memoria (función pura, sin tocar el disco)."""
    dns = cfg.setdefault("dns", {})
    dns["anonymize_client_ip"] = True
    proxies = dns.setdefault("trusted_proxies", [])
    for p in ("127.0.0.0/8", "::1/128"):
        if p not in proxies:
            proxies.append(p)

    # DoH sin TLS dentro del servidor: el HTTPS lo pone Caddy delante.
    if "doh" in cfg.get("http", {}):  # AdGuard Home 1.x
        cfg["http"]["doh"]["insecure_enabled"] = True
    else:  # versiones 0.107
        cfg.setdefault("tls", {})["allow_unencrypted_doh"] = True

    ql = cfg.setdefault("querylog", {})
    ql["enabled"] = False
    ql["file_enabled"] = False

    filters = cfg.get("filters") or []
    by_url = {f.get("url"): f for f in filters}
    next_id = max([int(f.get("id", 0)) for f in filters] + [0]) + 1
    for name, url in FILTERS:
        if url in by_url:
            by_url[url]["enabled"] = True
        else:
            filters.append({"enabled": True, "url": url, "name": name, "id": next_id})
            next_id += 1
    cfg["filters"] = filters

    rules = cfg.get("user_rules") or []
    for r in USER_RULES:
        if r not in rules:
            rules.append(r)
    cfg["user_rules"] = rules
    return cfg


def main():
    path = sys.argv[1] if len(sys.argv) > 1 else "/opt/AdGuardHome/AdGuardHome.yaml"
    with open(path, encoding="utf-8") as f:
        cfg = yaml.safe_load(f)
    subprocess.run(["systemctl", "stop", "AdGuardHome"], check=False)
    adjust(cfg)
    with open(path, "w", encoding="utf-8") as f:
        yaml.safe_dump(cfg, f, sort_keys=False, allow_unicode=True)
    subprocess.run(["systemctl", "start", "AdGuardHome"], check=True)
    print("AdGuard Home ajustado.")


if __name__ == "__main__":
    main()
