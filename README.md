<p align="center">
  <img src="./assets/banner.svg" alt="CH4RL13 — SOC · Respuesta a incidentes · DFIR" width="100%">
</p>

<p align="center">
  <img src="./assets/transmision.svg" alt="De la alerta al veredicto, con evidencia que aguanta" width="100%">
</p>

<p align="center">
  <a href="https://carlosvillalbalagos.com"><img src="https://img.shields.io/badge/BASE-carlosvillalbalagos.com-2ee6f0?style=for-the-badge&labelColor=070d14&logo=cloudflare&logoColor=2ee6f0" alt="Web"></a>
  <a href="https://cti.carlosvillalbalagos.com"><img src="https://img.shields.io/badge/PANEL-NEWS_CTI-2ee6f0?style=for-the-badge&labelColor=070d14" alt="Panel News CTI"></a>
  <a href="https://dfir.carlosvillalbalagos.com"><img src="https://img.shields.io/badge/PANEL-FTRIAGE_DFIR-2ee6f0?style=for-the-badge&labelColor=070d14" alt="Panel FtriageDFIR"></a>
  <a href="https://box.carlosvillalbalagos.com"><img src="https://img.shields.io/badge/PANEL-MALPIPE_BOX-2ee6f0?style=for-the-badge&labelColor=070d14" alt="Panel Malpipe"></a>
  <a href="https://linkedin.com/in/carlos-villalba-lagos"><img src="https://img.shields.io/badge/ENLACE-LINKEDIN-0e7490?style=for-the-badge&labelColor=070d14&logo=linkedin&logoColor=2ee6f0" alt="LinkedIn"></a>
  <a href="mailto:contact@carlosvillalbalagos.com"><img src="https://img.shields.io/badge/CANAL-CORREO-2a3d4d?style=for-the-badge&labelColor=070d14&logo=maildotru&logoColor=8ea6bb" alt="Contacto"></a>
</p>

<p align="center">
  <img src="https://img.shields.io/badge/Threat_Intelligence_101-1b2e3c?style=flat-square" alt="Threat Intelligence 101">
  <img src="https://img.shields.io/badge/Ciberseguridad_IT%2FOT-1b2e3c?style=flat-square" alt="Ciberseguridad IT/OT">
</p>

## `00 // FICHA DE IDENTIFICACIÓN`

```yaml
title: Tecnico de ciberseguridad (SIEM y automatizacion) con perfil DFIR e incident response
id: ch4rl13-2026
status: operativo
description: |
    Detecta a un analista de SOC, construye lo mismo que hace dentro:
    triage forense con cadena de custodia,
    detecciones con su prueba de ataque asignada,
    respuesta automatica que sabe cuando no actuar
    e infraestructura.
references:
    - https://carlosvillalbalagos.com
    - https://cti.carlosvillalbalagos.com
    - https://dfir.carlosvillalbalagos.com
    - https://box.carlosvillalbalagos.com
logsource:
    product: soc
    service: operativo
    category: respuesta_a_incidentes
detection:
    selection_rol:
        funcion:
            - administracion de SIEM (Splunk) e ingesta de logs
            - triaje y escalado de alertas
            - investigacion y analisis de causa raiz
            - ingenieria de deteccion
            - automatizacion de la respuesta (SOAR)
            - triage forense y cadena de custodia
    selection_prueba:
        operaciones_en_produccion: 3
        repositorios_publicos: 9
    filter_ruido:
        proyecto: teoria & practica
    condition: selection_rol and selection_prueba and not filter_ruido
falsepositives:
    - Perfiles que enumeran herramientas sin nada desplegado detras
level: high
```

## `01 // LO QUE CONSTRUYO Y DÓNDE ESTÁ LA PRUEBA`

Cada afirmación tiene un repositorio detrás. Si algo de aquí no se sostiene al abrirlo, abre un issue.

El código de estos proyectos está escrito con ayuda de IA (Claude); desde octubre de 2026 los commits lo indican con `Co-Authored-By`. Las decisiones de diseño y su validación son responsabilidad mía.

| Capacidad | Dónde está la prueba |
|---|---|
| **Detection as code** — 127 reglas Sigma mapeadas a ATT&CK y a pruebas de Atomic Red Team, convertidas a Splunk, Sentinel, Wazuh y Elastic, con mapeo Zero Trust y normativo | [DetectionLab](https://github.com/BlueShield-Ch4rl13/DetectionLab) |
| **Respuesta automática multi-SIEM y multi-SOAR** — los playbooks ejecutados con una política escrita en código: qué se contiene solo y qué espera a una persona | [ResponseLab](https://github.com/BlueShield-Ch4rl13/ResponseLab) |
| **Triage forense multiplataforma** con cadena de custodia y veredicto razonado | [FtriageDFIR](https://github.com/BlueShield-Ch4rl13/FtriageDFIR) · [panel en vivo](https://dfir.carlosvillalbalagos.com) |
| **Despliegue y ajuste de SIEM** — Wazuh, Suricata y detección en kernel; Splunk con ingesta, índices y reglas como código | [Infra-SocAnalyst](https://github.com/BlueShield-Ch4rl13/Infra-SocAnalyst) · [SplunkLab](https://github.com/BlueShield-Ch4rl13/SplunkLab) |
| **Inteligencia de amenazas automatizada**: fallos de seguridad que van saliendo (26 fuentes), CVE de la semana priorizados por explotación real, sistemas en riesgo y lenguajes comprometidos | [ScriptNewsCTI](https://github.com/BlueShield-Ch4rl13/ScriptNewsCTI) · [panel en vivo](https://cti.carlosvillalbalagos.com) |
| **Análisis de malware** estático y dinámico (tria.ge hoy; CAPEv2 propio cuando esté el laboratorio), configuración de familias, cruce con la inteligencia y exportación a STIX 2.1 y MISP | [Malpipe](https://github.com/BlueShield-Ch4rl13/Malpipe) · [analizar en el navegador](https://box.carlosvillalbalagos.com) |
| **Automatización de respuesta** — SOAR con TheHive, MISP y Shuffle; exportada también a Splunk SOAR, Cortex XSOAR, n8n y Sentinel | [Infra-SocAnalyst](https://github.com/BlueShield-Ch4rl13/Infra-SocAnalyst) · [ResponseLab](https://github.com/BlueShield-Ch4rl13/ResponseLab) |

## `02 // OPERACIONES`

<img src="https://img.shields.io/badge/OP--01-070d14?style=flat-square&labelColor=070d14&color=2ee6f0" alt="OP-01"> **NEWS CTI** &nbsp; <img src="https://img.shields.io/badge/%E2%97%8F_OPERATIVO-0d2027?style=flat-square&labelColor=0d2027&color=2ee6f0" alt="Operativo"><br>
Panel de ciberamenazas que se responde solo. Prioriza **por explotación activa, no por CVSS teórico**: un 7.5 que ya está en el catálogo KEV pesa más que un 9.8 sin exploit conocido. Cada 3 horas recoge **los fallos de seguridad que van saliendo** (avisos de 26 fuentes: INCIBE-CERT, CISA, CERT-EU, Microsoft, Cisco, Fortinet, Chrome, ZDI…, cruzados con KEV y EPSS para marcar lo que ya se explota, lo de día cero y lo que sale sin parche), ordena los CVE de la semana (NVD) por explotación real (KEV, SSVC de CISA, EPSS, Exploit-DB), dice **qué sistemas están en riesgo** (Windows, Linux, red y VPN, routers, nube, IA…) y **si un lenguaje está comprometido**: el propio intérprete explotado o paquetes maliciosos en npm, PyPI, Maven y compañía. Dentro, un **buscador** mira a la vez en avisos, CVE e IoCs y responde si una IP, un dominio, un hash o un CVE aparece en los datos de hoy. Y se lleva fuera del panel: **feed MISP** de los IoCs para suscribirlo desde cualquier MISP, **feed Atom** de los avisos que importan, **alertas por webhook** (n8n) cuando sale algo explotado o de un producto vigilado, lista de vigilancia propia y tendencia de seis meses. Sus indicadores alimentan cada decisión de ResponseLab.<br>
<img src="https://img.shields.io/badge/-Python-070d14?style=flat-square&logo=python&logoColor=2ee6f0" alt="Python"> <img src="https://img.shields.io/badge/-KEV_CISA-1b2e3c?style=flat-square" alt="KEV CISA"> <img src="https://img.shields.io/badge/-NVD_·_EPSS-1b2e3c?style=flat-square" alt="NVD y EPSS"> <img src="https://img.shields.io/badge/-GitHub_Advisory_DB-1b2e3c?style=flat-square" alt="GitHub Advisory Database"> <img src="https://img.shields.io/badge/-INCIBE_·_CERT--EU-1b2e3c?style=flat-square" alt="INCIBE-CERT y CERT-EU"> &nbsp; `26 fuentes de avisos` `+3.000 CVE/semana priorizados` `~2.000 IoCs por refresco` `feed MISP` `refresco 3 h`<br>
▸ [**abrir panel**](https://cti.carlosvillalbalagos.com) &nbsp; ▸ [código](https://github.com/BlueShield-Ch4rl13/ScriptNewsCTI)

<img src="https://img.shields.io/badge/OP--02-070d14?style=flat-square&labelColor=070d14&color=2ee6f0" alt="OP-02"> **FTRIAGE DFIR** &nbsp; <img src="https://img.shields.io/badge/%E2%97%8F_OPERATIVO-0d2027?style=flat-square&labelColor=0d2027&color=2ee6f0" alt="Operativo"><br>
Triage forense sobre tres sistemas. Recolecta en el **orden de volatilidad de la RFC 3227**, hashea cada artefacto en la adquisición y cierra con un veredicto razonado: comprometido, sospechoso o sin indicadores. ResponseLab está preparado para lanzarlo solo al contener un equipo.<br>
<img src="https://img.shields.io/badge/-Python-070d14?style=flat-square&logo=python&logoColor=2ee6f0" alt="Python"> <img src="https://img.shields.io/badge/-Windows-070d14?style=flat-square&logo=windows&logoColor=2ee6f0" alt="Windows"> <img src="https://img.shields.io/badge/-Linux-070d14?style=flat-square&logo=linux&logoColor=2ee6f0" alt="Linux"> <img src="https://img.shields.io/badge/-macOS-070d14?style=flat-square&logo=apple&logoColor=2ee6f0" alt="macOS"> &nbsp; `cadena de custodia` `ATT&CK`<br>
▸ [**abrir panel**](https://dfir.carlosvillalbalagos.com) &nbsp; ▸ [código](https://github.com/BlueShield-Ch4rl13/FtriageDFIR)

<img src="https://img.shields.io/badge/OP--03-070d14?style=flat-square&labelColor=070d14&color=2ee6f0" alt="OP-03"> **MALPIPE** &nbsp; <img src="https://img.shields.io/badge/%E2%97%8F_OPERATIVO-0d2027?style=flat-square&labelColor=0d2027&color=2ee6f0" alt="Operativo"><br>
Análisis de malware estático y dinámico. La muestra se detona en un sandbox, nunca en la máquina del analista: hoy en tria.ge y, cuando el laboratorio tenga su segundo equipo, en un **CAPEv2 propio** en una VLAN aislada; saca la configuración de **Cobalt Strike, Remcos y njRAT** (el C2, la campaña), cruza cada indicador con News CTI y exporta a **STIX 2.1 y MISP**. Su portal corre entero en el navegador (Python y YARA-X en WebAssembly): cualquiera comprueba un fichero sin subirlo a ningún sitio. Su veredicto, enviado a ResponseLab, propone bloquear el hash en toda la flota.<br>
<img src="https://img.shields.io/badge/-Python-070d14?style=flat-square&logo=python&logoColor=2ee6f0" alt="Python"> <img src="https://img.shields.io/badge/-WebAssembly-070d14?style=flat-square&logo=webassembly&logoColor=2ee6f0" alt="WebAssembly"> <img src="https://img.shields.io/badge/-YARA--X-1b2e3c?style=flat-square" alt="YARA-X"> <img src="https://img.shields.io/badge/-CAPEv2-1b2e3c?style=flat-square" alt="CAPEv2"> <img src="https://img.shields.io/badge/-STIX_·_MISP-1b2e3c?style=flat-square" alt="STIX y MISP"> &nbsp; `la muestra no sale del navegador` `configuración de familias` `ATT&CK`<br>
▸ [**analizar un fichero**](https://box.carlosvillalbalagos.com) &nbsp; ▸ [código](https://github.com/BlueShield-Ch4rl13/Malpipe)

<img src="https://img.shields.io/badge/OP--04-070d14?style=flat-square&labelColor=070d14&color=f0a72e" alt="OP-04"> **INFRA-SOCANALYST** &nbsp; <img src="https://img.shields.io/badge/%E2%97%90_LISTO_PARA_DESPLEGAR-070d14?style=flat-square&labelColor=070d14&color=f0a72e" alt="Listo para desplegar"><br>
SOC completo con detección en **tres capas**: Suricata ve el C2 aunque el endpoint mienta, Wazuh ve integridad y configuración, Falco y Tetragon ven las llamadas al sistema dentro de contenedores. Evadir una es viable; evadir las tres, caro.<br>
<img src="https://img.shields.io/badge/-Docker-070d14?style=flat-square&logo=docker&logoColor=2ee6f0" alt="Docker"> <img src="https://img.shields.io/badge/-Wazuh-1b2e3c?style=flat-square" alt="Wazuh"> <img src="https://img.shields.io/badge/-Suricata-1b2e3c?style=flat-square" alt="Suricata"> <img src="https://img.shields.io/badge/-Falco-1b2e3c?style=flat-square" alt="Falco"> <img src="https://img.shields.io/badge/-Tetragon-1b2e3c?style=flat-square" alt="Tetragon"> <img src="https://img.shields.io/badge/-MISP-1b2e3c?style=flat-square" alt="MISP"> <img src="https://img.shields.io/badge/-TheHive-1b2e3c?style=flat-square" alt="TheHive"><br>
▸ [código](https://github.com/BlueShield-Ch4rl13/Infra-SocAnalyst)

<img src="https://img.shields.io/badge/OP--05-070d14?style=flat-square&labelColor=070d14&color=f0a72e" alt="OP-05"> **DETECTIONLAB** &nbsp; <img src="https://img.shields.io/badge/%E2%97%90_VALIDADO_EN_CI-070d14?style=flat-square&labelColor=070d14&color=f0a72e" alt="Validado en CI"><br>
Detection engineering y purple team. Reglas **Sigma** generadas para **cuatro SIEM** desde una sola fuente, cada una con su técnica ATT&CK y su prueba de Atomic Red Team asignada; el estado real de cada una (probada, detectada o pendiente) está en `purple/atomic-map.md`. Una regla que nunca se ha probado contra el ataque que dice detectar no es cobertura, es una hipótesis, y el mapa lo dice regla a regla. Incluye el *Detection Pack* que estaba planificado: mapeo Zero Trust (NIST 800-207, CISA ZTMM 2.0) y normativo (ENS, NIS2, DORA, RGPD, ISO 27001/22301), y los 15 playbooks de respuesta que ejecuta ResponseLab.<br>
<img src="https://img.shields.io/badge/-Sigma-1b2e3c?style=flat-square" alt="Sigma"> <img src="https://img.shields.io/badge/-Atomic_Red_Team-1b2e3c?style=flat-square" alt="Atomic Red Team"> <img src="https://img.shields.io/badge/-MITRE_ATT%26CK-1b2e3c?style=flat-square" alt="MITRE ATT&CK"> <img src="https://img.shields.io/badge/-Splunk-070d14?style=flat-square&logo=splunk&logoColor=2ee6f0" alt="Splunk"> <img src="https://img.shields.io/badge/-Sentinel-070d14?style=flat-square&logo=microsoftazure&logoColor=2ee6f0" alt="Sentinel"> <img src="https://img.shields.io/badge/-Wazuh-1b2e3c?style=flat-square" alt="Wazuh"> <img src="https://img.shields.io/badge/-Elastic-070d14?style=flat-square&logo=elastic&logoColor=2ee6f0" alt="Elastic"> &nbsp; `127 reglas Sigma` `4 SIEM` `15 playbooks`<br>
▸ [código](https://github.com/BlueShield-Ch4rl13/DetectionLab)

<img src="https://img.shields.io/badge/OP--06-070d14?style=flat-square&labelColor=070d14&color=f0a72e" alt="OP-06"> **SPLUNKLAB** &nbsp; <img src="https://img.shields.io/badge/%E2%97%90_LISTO_PARA_DESPLEGAR-070d14?style=flat-square&labelColor=070d14&color=f0a72e" alt="Listo para desplegar"><br>
Splunk desde cero en Docker Compose, con ficheros versionados en vez de clics: ingesta por **HEC y Universal Forwarder**, índice y parseo en `.conf`, **21 reglas** de detección con ventana, umbral y silenciado, y los datos de vuelta a JSON, CSV y un dashboard propio por la **API REST**.<br>
<img src="https://img.shields.io/badge/-Splunk-070d14?style=flat-square&logo=splunk&logoColor=2ee6f0" alt="Splunk"> <img src="https://img.shields.io/badge/-Docker-070d14?style=flat-square&logo=docker&logoColor=2ee6f0" alt="Docker"> <img src="https://img.shields.io/badge/-SPL-1b2e3c?style=flat-square" alt="SPL"> &nbsp; `HEC 8088` `21 detecciones` `API REST`<br>
▸ [código](https://github.com/BlueShield-Ch4rl13/SplunkLab)

<img src="https://img.shields.io/badge/OP--07-070d14?style=flat-square&labelColor=070d14&color=f0a72e" alt="OP-07"> **RESPONSELAB** &nbsp; <img src="https://img.shields.io/badge/%E2%97%90_LISTO_PARA_DESPLEGAR-070d14?style=flat-square&labelColor=070d14&color=f0a72e" alt="Listo para desplegar"><br>
Respuesta a incidentes como código, multi-SIEM y multi-SOAR. Ejecuta los playbooks de DetectionLab con una política escrita en código: una acción solo va sola si su **radio es estrecho y se puede deshacer**. Nada que afecte a una cuenta o a toda la organización se ejecuta sin una persona, y un controlador de dominio o un HMI de planta no se tocan solos. Motor multi-cliente (MSSP), la misma lógica exportada a cinco SOAR y diez ataques simulados con alertas reales que el CI repite en cada cambio. Listo para el servidor de `OP-08`: un script genera los secretos y la configuración de Wazuh, Splunk y pfSense, y el CI levanta el despliegue con TLS, lo comprueba, hace una copia y la restaura en cada cambio.<br>
<img src="https://img.shields.io/badge/-Python-070d14?style=flat-square&logo=python&logoColor=2ee6f0" alt="Python"> <img src="https://img.shields.io/badge/-FastAPI-070d14?style=flat-square&logo=fastapi&logoColor=2ee6f0" alt="FastAPI"> <img src="https://img.shields.io/badge/-Wazuh-1b2e3c?style=flat-square" alt="Wazuh"> <img src="https://img.shields.io/badge/-Sentinel-070d14?style=flat-square&logo=microsoftazure&logoColor=2ee6f0" alt="Sentinel"> <img src="https://img.shields.io/badge/-Cortex_XSOAR-1b2e3c?style=flat-square" alt="Cortex XSOAR"> <img src="https://img.shields.io/badge/-Shuffle-1b2e3c?style=flat-square" alt="Shuffle"> <img src="https://img.shields.io/badge/-Defender_·_CrowdStrike-1b2e3c?style=flat-square" alt="Defender y CrowdStrike"> &nbsp; `239 reglas` `54 acciones` `+1.200 pruebas` `RGPD · NIS2 · DORA`<br>
▸ [código](https://github.com/BlueShield-Ch4rl13/ResponseLab)

```
   OP-01 ──►  OP-05 ──►  OP-04 · OP-06 ──►  OP-07 ──►  OP-02 · OP-03
   qué pasa   reglas     los SIEM           responde   investiga equipo
   ahí fuera  mapeadas   alertan            solo       y muestra
```

## `03 // ÚLTIMOS DESPLIEGUES`

<!-- Este bloque lo reescribe scripts/generar_perfil.py cada lunes. No editar a mano. -->
<!-- INICIO:DESPLIEGUES -->
`05/11` **BlueShield-Ch4rl13** — Merge pull request #10 from BlueShield-Ch4rl13/cti-buscador · [`72f7ed3`](https://github.com/BlueShield-Ch4rl13/BlueShield-Ch4rl13/commit/72f7ed300ea79feb230359bc7ccc431c7da4fa50)<br>
`05/11` **ScriptNewsCTI** — Merge pull request #14 from BlueShield-Ch4rl13/panel-visual · [`39c3a13`](https://github.com/BlueShield-Ch4rl13/ScriptNewsCTI/commit/39c3a1351f23c09feda15ac9048392f2c4d9c338)<br>
`05/11` **BlueShield-Ch4rl13** — Perfil: el buscador del panel de News CTI · [`e65815a`](https://github.com/BlueShield-Ch4rl13/BlueShield-Ch4rl13/commit/e65815a5f0c4580feea4a618d8817eaabe6b80b8)<br>
`05/11` **ScriptNewsCTI** — Panel: buscador de todo, la semana en graficas y menu de secciones · [`62212c4`](https://github.com/BlueShield-Ch4rl13/ScriptNewsCTI/commit/62212c407596b4f60d060bddbe06a60f17cd490f)<br>
`05/11` **BlueShield-Ch4rl13** — Merge pull request #9 from BlueShield-Ch4rl13/resumen-menos-ruido · [`e5804b0`](https://github.com/BlueShield-Ch4rl13/BlueShield-Ch4rl13/commit/e5804b085a739c1612c5b75f0068ba920f169bfe)
<!-- FIN:DESPLIEGUES -->

## `04 // PRÓXIMAS OPERACIONES`

| | Operación | Qué será | Estado |
|---|---|---|---|
| **`OP-08`** | HomeLab (privado) | Servidor propio en casa donde corren a la vez todas las operaciones, con la red segmentada por VLAN como en `OP-04`: el SOC, el atacante y las víctimas sin apagar nada, ResponseLab conteniendo de verdad y un subdominio público para ver los datos. Plan escrito: máquinas, VLAN, orden de despliegue y lista para darlo por bueno. El repositorio es privado porque describe la red de casa. | `EN MONTAJE` |
| **`RPT-02`** | [Informe de incidente](https://carlosvillalbalagos.com/writeups/rpt-02) | Un equipo comprometido en laboratorio, examinado con FtriageDFIR de principio a fin: metodología NIST SP 800-61, cadena de custodia, línea temporal, mapeo ATT&CK y veredicto con nivel de confianza. | `EN REDACCIÓN` |

<sub>Ya publicado: <a href="https://carlosvillalbalagos.com/writeups/rpt-01"><code>RPT-01</code>, la metodología de scoring de IoCs de News CTI</a> y <a href="https://carlosvillalbalagos.com/writeups/rpt-03"><code>RPT-03</code>, la cobertura declarada y demostrada de DetectionLab</a>; la web también <a href="https://carlosvillalbalagos.com/en/">en inglés</a>. Entregados desde la última revisión: los <b>feeds MISP y Atom y las alertas</b> de <code>OP-01</code>, y <b>CodeQL y CI</b> en todos los repositorios (SplunkLab e Infra-SocAnalyst ya validan sus <code>docker-compose</code> en cada cambio). Lo siguiente es desplegarlo todo en el servidor de <code>OP-08</code> y probarlo con ataques reales.</sub>

## `05 // ARSENAL`

**`SIEM Y SOAR`**<br>
<img src="https://img.shields.io/badge/-Wazuh-1b2e3c?style=flat-square" alt="Wazuh"> <img src="https://img.shields.io/badge/-Splunk-070d14?style=flat-square&logo=splunk&logoColor=2ee6f0" alt="Splunk"> <img src="https://img.shields.io/badge/-Microsoft_Sentinel-070d14?style=flat-square&logo=microsoftazure&logoColor=2ee6f0" alt="Sentinel"> <img src="https://img.shields.io/badge/-Elastic_Security-070d14?style=flat-square&logo=elastic&logoColor=2ee6f0" alt="Elastic Security"> <img src="https://img.shields.io/badge/-Google_SecOps-070d14?style=flat-square&logo=googlecloud&logoColor=2ee6f0" alt="Google SecOps"> <img src="https://img.shields.io/badge/-Devo-1b2e3c?style=flat-square" alt="Devo"> <img src="https://img.shields.io/badge/-Cortex_XSOAR-1b2e3c?style=flat-square" alt="Cortex XSOAR"> <img src="https://img.shields.io/badge/-Shuffle-1b2e3c?style=flat-square" alt="Shuffle">

**`RESPUESTA A INCIDENTES`**<br>
<img src="https://img.shields.io/badge/-TheHive-1b2e3c?style=flat-square" alt="TheHive"> <img src="https://img.shields.io/badge/-MISP-1b2e3c?style=flat-square" alt="MISP"> <img src="https://img.shields.io/badge/-ServiceNow-070d14?style=flat-square&logo=servicenow&logoColor=2ee6f0" alt="ServiceNow"> <img src="https://img.shields.io/badge/-Request_Tracker-1b2e3c?style=flat-square" alt="Request Tracker"> <img src="https://img.shields.io/badge/-NIST_SP_800--61-1b2e3c?style=flat-square" alt="NIST SP 800-61"> <img src="https://img.shields.io/badge/-NIS2_·_DORA_·_RGPD-1b2e3c?style=flat-square" alt="NIS2, DORA y RGPD">

**`FORENSE`**<br>
<img src="https://img.shields.io/badge/-Volatility-1b2e3c?style=flat-square" alt="Volatility"> <img src="https://img.shields.io/badge/-Autopsy-1b2e3c?style=flat-square" alt="Autopsy"> <img src="https://img.shields.io/badge/-Plaso-1b2e3c?style=flat-square" alt="Plaso"> <img src="https://img.shields.io/badge/-YARA-1b2e3c?style=flat-square" alt="YARA"> <img src="https://img.shields.io/badge/-RFC_3227-1b2e3c?style=flat-square" alt="RFC 3227"> <img src="https://img.shields.io/badge/-Cadena_de_custodia-1b2e3c?style=flat-square" alt="Cadena de custodia">

**`DETECCIÓN`**<br>
<img src="https://img.shields.io/badge/-Sigma-1b2e3c?style=flat-square" alt="Sigma"> <img src="https://img.shields.io/badge/-YARA--L-1b2e3c?style=flat-square" alt="YARA-L"> <img src="https://img.shields.io/badge/-Suricata-1b2e3c?style=flat-square" alt="Suricata"> <img src="https://img.shields.io/badge/-Snort-1b2e3c?style=flat-square" alt="Snort"> <img src="https://img.shields.io/badge/-MITRE_ATT%26CK-1b2e3c?style=flat-square" alt="MITRE ATT&CK"> <img src="https://img.shields.io/badge/-Detection_as_Code-1b2e3c?style=flat-square" alt="Detection as Code">

**`ENDPOINT Y RED`**<br>
<img src="https://img.shields.io/badge/-Falco-1b2e3c?style=flat-square" alt="Falco"> <img src="https://img.shields.io/badge/-Tetragon-1b2e3c?style=flat-square" alt="Tetragon"> <img src="https://img.shields.io/badge/-Sysmon-070d14?style=flat-square&logo=windows&logoColor=2ee6f0" alt="Sysmon"> <img src="https://img.shields.io/badge/-Palo_Alto-1b2e3c?style=flat-square" alt="Palo Alto"> <img src="https://img.shields.io/badge/-Juniper-1b2e3c?style=flat-square" alt="Juniper"> <img src="https://img.shields.io/badge/-Imperva-1b2e3c?style=flat-square" alt="Imperva"> <img src="https://img.shields.io/badge/-Cloudflare_WAF-070d14?style=flat-square&logo=cloudflare&logoColor=2ee6f0" alt="Cloudflare WAF">

**`IDENTIDAD Y CORREO`**<br>
<img src="https://img.shields.io/badge/-Entra_ID-070d14?style=flat-square&logo=microsoftazure&logoColor=2ee6f0" alt="Entra ID"> <img src="https://img.shields.io/badge/-Intune-070d14?style=flat-square&logo=microsoftazure&logoColor=2ee6f0" alt="Intune"> <img src="https://img.shields.io/badge/-CyberArk-1b2e3c?style=flat-square" alt="CyberArk"> <img src="https://img.shields.io/badge/-HashiCorp_Vault-070d14?style=flat-square&logo=vault&logoColor=2ee6f0" alt="Vault"> <img src="https://img.shields.io/badge/-Proofpoint-1b2e3c?style=flat-square" alt="Proofpoint"> <img src="https://img.shields.io/badge/-Netskope-1b2e3c?style=flat-square" alt="Netskope">

**`AUTOMATIZACIÓN`**<br>
<img src="https://img.shields.io/badge/-Python-070d14?style=flat-square&logo=python&logoColor=2ee6f0" alt="Python"> <img src="https://img.shields.io/badge/-PowerShell-1b2e3c?style=flat-square" alt="PowerShell"> <img src="https://img.shields.io/badge/-Bash-070d14?style=flat-square&logo=gnubash&logoColor=2ee6f0" alt="Bash"> <img src="https://img.shields.io/badge/-Docker-070d14?style=flat-square&logo=docker&logoColor=2ee6f0" alt="Docker"> <img src="https://img.shields.io/badge/-GitHub_Actions-070d14?style=flat-square&logo=githubactions&logoColor=2ee6f0" alt="GitHub Actions"> <img src="https://img.shields.io/badge/-Git-070d14?style=flat-square&logo=git&logoColor=2ee6f0" alt="Git">

## `06 // ESTADO DEL PUESTO`

<p align="center">
  <img src="./assets/estado.svg" alt="Estado del puesto" width="100%">
</p>

<sub>Panel regenerado cada lunes desde la API de GitHub por <a href="./.github/workflows/actualizar-perfil.yml">una Action</a>. No muestra estrellas ni seguidores a propósito: miden popularidad, no trabajo.</sub>

---

<sub>Objetivo: <b>SOC L2/L3 o DFIR/IR</b>. Si ves algo mal hecho, abre un issue: prefiero la corrección a la estrella.</sub>
