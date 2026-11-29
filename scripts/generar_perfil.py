#!/usr/bin/env python3
"""
Genera las dos partes vivas del README de perfil:

  1. assets/estado.svg   -> panel "ESTADO DEL PUESTO" con las cifras reales
                            de la cuenta, en el estilo militar del banner
  2. El bloque de ÚLTIMOS DESPLIEGUES dentro del README, entre los
     marcadores <!-- INICIO:DESPLIEGUES --> y <!-- FIN:DESPLIEGUES -->

Se ejecuta solo desde .github/workflows/actualizar-perfil.yml, los lunes.
No necesita token propio: usa el GITHUB_TOKEN que la Action ya provee.

Nota de diseño: el panel NO muestra estrellas ni seguidores. Con un perfil
joven esas cifras restan, y ademas miden popularidad, no trabajo. Muestra
lo que si dice algo: repositorios propios, lenguajes, actividad reciente y
las operaciones en produccion.

Uso local (opcional):
    GITHUB_TOKEN=ghp_xxx python3 scripts/generar_perfil.py
"""
from __future__ import annotations

import json
import os
import re
import sys
import urllib.error
import urllib.request
from datetime import datetime, timedelta, timezone
from pathlib import Path

USUARIO = "BlueShield-Ch4rl13"
RAIZ = Path(__file__).resolve().parent.parent
SALIDA_SVG = RAIZ / "assets" / "estado.svg"
README = RAIZ / "README.md"
MARCA_INI = "<!-- INICIO:DESPLIEGUES -->"
MARCA_FIN = "<!-- FIN:DESPLIEGUES -->"

# Operaciones con panel publico. Se cuentan aparte porque es la cifra que
# de verdad diferencia el perfil.
PANELES = 3  # cti, dfir y box (Malpipe)

# Ventana de "commits recientes" y autores que no cuentan como trabajo propio
# (los bots que refrescan datos cada pocas horas inflarian la cifra).
DIAS_RECIENTES = 30
BOTS = {"github-actions[bot]", "dependabot[bot]", "cti-bot"}


def api(ruta: str):
    req = urllib.request.Request(
        f"https://api.github.com{ruta}",
        headers={
            "Accept": "application/vnd.github+json",
            "User-Agent": "perfil-ch4rl13",
            **({"Authorization": f"Bearer {os.environ['GITHUB_TOKEN']}"}
               if os.environ.get("GITHUB_TOKEN") else {}),
        },
    )
    try:
        with urllib.request.urlopen(req, timeout=30) as r:
            return json.loads(r.read())
    except urllib.error.HTTPError as e:
        print(f"  aviso: {ruta} devolvio {e.code}", file=sys.stderr)
        return None
    except (urllib.error.URLError, TimeoutError, json.JSONDecodeError, OSError) as e:
        # Red caida, timeout o JSON corrupto: se avisa y se sigue sin tocar nada.
        print(f"  aviso: {ruta} fallo ({type(e).__name__}: {e})", file=sys.stderr)
        return None


def recoger():
    repos = api(f"/users/{USUARIO}/repos?per_page=100&type=owner") or []
    repos = [r for r in repos if not r.get("fork")]

    lenguajes: dict[str, int] = {}
    for r in repos:
        if r.get("language"):
            lenguajes[r["language"]] = lenguajes.get(r["language"], 0) + 1

    # Los commits se leen repo a repo. Antes salian de la API de eventos, que
    # en 2025 dejo de incluir la lista de commits en los PushEvent: el perfil
    # decia "sin actividad publica reciente" aunque hubiera commits de ese dia.
    desde = (datetime.now(timezone.utc) - timedelta(days=DIAS_RECIENTES)).strftime("%Y-%m-%dT%H:%M:%SZ")
    commits, fallos = [], 0
    for r in repos:
        lista = api(f"/repos/{r['full_name']}/commits?since={desde}&per_page=100")
        if lista is None:
            fallos += 1
            continue
        for c in lista:
            autor = (c.get("author") or {}).get("login") or ""
            nombre = ((c.get("commit") or {}).get("author") or {}).get("name") or ""
            if autor in BOTS or nombre in BOTS or (c.get("author") or {}).get("type") == "Bot":
                continue
            commits.append({
                "repo": r["name"], "full_name": r["full_name"], "sha": c["sha"],
                "mensaje": ((c.get("commit") or {}).get("message") or "").split("\n")[0].strip(),
                "fecha": ((c.get("commit") or {}).get("author") or {}).get("date") or "",
            })
    commits.sort(key=lambda c: c["fecha"], reverse=True)

    return {
        "repos": len(repos),
        "lenguajes": sorted(lenguajes.items(), key=lambda x: -x[1])[:4],
        "commits_recientes": len(commits),
        "paneles": PANELES,
        "commits": commits,
        "eventos_ok": fallos < len(repos),  # False = no se pudo leer ningun repo (no pisar el bloque)
        "repos_detalle": repos,
    }


# ─────────────────────────────────────────────────────────────────────
# Panel SVG
# ─────────────────────────────────────────────────────────────────────
MONO = "ui-monospace, SFMono-Regular, Menlo, Consolas, monospace"


def esc(t) -> str:
    """Escapa texto para interpolarlo con seguridad dentro del SVG/XML."""
    return (str(t).replace("&", "&amp;").replace("<", "&lt;")
            .replace(">", "&gt;").replace('"', "&quot;"))


def generar_svg(d) -> str:
    ancho, alto = 1200, 190
    partes = [
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{ancho}" height="{alto}" '
        f'viewBox="0 0 {ancho} {alto}" role="img" aria-label="Estado del puesto">',
        '<defs><linearGradient id="s" x1="0" y1="0" x2="1" y2="0">'
        '<stop offset="0%" stop-color="#2ee6f0"/><stop offset="45%" stop-color="#0e7490"/>'
        '<stop offset="100%" stop-color="#070d14"/></linearGradient>'
        '<pattern id="g" width="30" height="30" patternUnits="userSpaceOnUse">'
        '<path d="M30 0H0V30" fill="none" stroke="#15242f" stroke-width="1"/></pattern></defs>',
        f'<rect width="{ancho}" height="{alto}" fill="#070d14"/>',
        f'<rect width="{ancho}" height="{alto}" fill="url(#g)" opacity="0.6"/>',
        f'<rect width="{ancho}" height="2" fill="url(#s)"/>',
        f'<text x="28" y="34" font-family="{MONO}" font-size="11" fill="#2ee6f0" '
        f'letter-spacing="3.4">// ESTADO DEL PUESTO //</text>',
        f'<text x="{ancho - 28}" y="34" text-anchor="end" font-family="{MONO}" font-size="10" '
        f'fill="#31485a" letter-spacing="2.4">ACTUALIZADO '
        f'{datetime.now(timezone.utc).strftime("%d/%m/%Y %H:%M")} UTC</text>',
    ]

    celdas = [
        (str(d["repos"]), "REPOSITORIOS"),
        (str(d["paneles"]), "PANELES EN VIVO"),
        (str(d["commits_recientes"]), f"COMMITS ({DIAS_RECIENTES} DIAS)"),
        (str(len(d["lenguajes"])), "LENGUAJES"),
    ]
    w, hueco, x0 = 272, 16, 28
    for i, (valor, etiqueta) in enumerate(celdas):
        x = x0 + i * (w + hueco)
        partes.append(f'<rect x="{x}" y="54" width="{w}" height="86" fill="#0b141c" stroke="#1c2b38"/>')
        partes.append(f'<rect x="{x}" y="54" width="{w}" height="2" fill="#2ee6f0" opacity="0.55"/>')
        partes.append(f'<text x="{x + 18}" y="102" font-family="{MONO}" font-size="30" '
                      f'font-weight="700" fill="#eaf4fa">{valor}</text>')
        partes.append(f'<text x="{x + 18}" y="124" font-family="{MONO}" font-size="10.5" '
                      f'fill="#5d7a90" letter-spacing="2">{etiqueta}</text>')

    if d["lenguajes"]:
        texto = "  ·  ".join(f"{esc(k)} ({esc(v)})" for k, v in d["lenguajes"])
        partes.append(f'<text x="28" y="168" font-family="{MONO}" font-size="12" fill="#6f8698">'
                      f'ARSENAL EN USO   {texto}</text>')

    partes.append(f'<rect y="{alto - 2}" width="{ancho}" height="2" fill="url(#s)"/>')
    partes.append("</svg>")
    return "\n".join(partes)


# ─────────────────────────────────────────────────────────────────────
# Bloque de últimos despliegues
# ─────────────────────────────────────────────────────────────────────
def generar_despliegues(d, maximo=5) -> str:
    lineas = []
    vistos = set()
    for c in d["commits"]:
        clave = (c["repo"], c["mensaje"])
        if clave in vistos or len(c["mensaje"]) < 4:
            continue
        vistos.add(clave)
        fecha = datetime.strptime(c["fecha"], "%Y-%m-%dT%H:%M:%SZ").strftime("%d/%m") if c["fecha"] else "--/--"
        url = f"https://github.com/{c['full_name']}/commit/{c['sha']}"
        lineas.append(f"`{fecha}` **{c['repo']}** — {c['mensaje']} · [`{c['sha'][:7]}`]({url})")
        if len(lineas) >= maximo:
            break

    if not lineas:
        return "_Sin actividad pública reciente._"
    return "<br>\n".join(lineas)


def main() -> int:
    print("Recogiendo datos de la cuenta...")
    d = recoger()
    if not d["repos_detalle"]:
        print("No se han podido leer los repositorios. Se aborta sin tocar nada.", file=sys.stderr)
        return 1

    SALIDA_SVG.parent.mkdir(parents=True, exist_ok=True)
    nuevo_svg = generar_svg(d)
    _sin_hora = lambda x: re.sub(r"ACTUALIZADO \d{2}/\d{2}/\d{4} \d{2}:\d{2} UTC", "", x)
    if not d.get("eventos_ok", True) and SALIDA_SVG.exists():
        # Sin commits legibles, "commits recientes" saldria a 0: se conserva el panel actual.
        print(f"  {SALIDA_SVG.relative_to(RAIZ)}: no se pudo leer ningun repo; se conserva el panel actual", file=sys.stderr)
    elif SALIDA_SVG.exists() and _sin_hora(SALIDA_SVG.read_text(encoding="utf-8")) == _sin_hora(nuevo_svg):
        print(f"  {SALIDA_SVG.relative_to(RAIZ)}: sin cambios de fondo, no se reescribe (evita commit de ruido)")
    else:
        SALIDA_SVG.write_text(nuevo_svg, encoding="utf-8")
        print(f"  {SALIDA_SVG.relative_to(RAIZ)}: {d['repos']} repos, "
              f"{d['commits_recientes']} commits recientes")

    if not d.get("eventos_ok", True):
        print("  README.md: no se pudo leer ningun repo; se conserva el bloque actual de despliegues", file=sys.stderr)
    elif README.exists() and MARCA_INI in README.read_text(encoding="utf-8"):
        texto = README.read_text(encoding="utf-8")
        bloque = generar_despliegues(d)
        nuevo = re.sub(
            re.escape(MARCA_INI) + r".*?" + re.escape(MARCA_FIN),
            lambda _: f"{MARCA_INI}\n{bloque}\n{MARCA_FIN}",  # funcion: no interpreta \1, \g<> ni \ de los mensajes de commit
            texto,
            flags=re.S,
        )
        README.write_text(nuevo, encoding="utf-8")
        print("  README.md: bloque de despliegues actualizado")
    else:
        print("  aviso: no encuentro los marcadores de despliegues en el README")

    return 0


if __name__ == "__main__":
    sys.exit(main())
