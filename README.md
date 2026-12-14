# Informe de incidente – Infección por NetSupport RAT

**TLP:CLEAR** · Análisis de tráfico de red · Ejercicio 2026-11-10 de malware-traffic-analysis.net

| Campo | Detalle |
|---|---|
| Analista | Carlos Gaudisa Molina |
| Fecha del informe | 14/12/2026 |
| Fecha del incidente | 10/11/2026 |
| Estado | Confirmado – acceso remoto no autorizado |
| Fuentes | PCAP del ejercicio, Zeek y Suricata (vía Zui), Wireshark, VirusTotal, RIPE DB |

El análisis parte de un ejercicio público de entrenamiento ([enlace](https://www.malware-traffic-analysis.net/2026/11/10/index.html)). El repositorio no contiene el PCAP ni muestras de malware, y los indicadores se presentan desactivados (`[.]`, `hxxp`).

---

## 1. Resumen

El 10/11/2026, a las 18:21 UTC, el equipo DESKTOP-5OMVI3L (10.11.10.147), con sesión iniciada por el usuario edward.winslow del dominio THELUCKYTURKEY, descargó mediante PowerShell un script desde `vericheckusgo[.]com`. Unos segundos después comenzó a comunicarse con un servidor de mando y control de NetSupport RAT en `93.152.209[.]36:443`, usando peticiones HTTP POST sin cifrar. La comunicación se mantuvo de forma periódica (aprox. cada 30 segundos) hasta el final de la captura, a las 20:24 UTC.

El hash del script descargado coincide con una muestra marcada como maliciosa en VirusTotal (22/58) y relacionada con la misma IP de C2, lo que confirma la relación entre la descarga inicial y la infección.

El atacante dispuso de acceso remoto a un equipo unido al dominio durante al menos dos horas. En el tráfico analizado no se observa exfiltración ni movimiento lateral, aunque no puede descartarse sin evidencias del propio equipo.

## 2. Entorno

| Elemento | Valor |
|---|---|
| Segmento LAN | 10.11.10.0/24 |
| Dominio AD | theluckyturkey[.]com (THELUCKYTURKEY) |
| Controlador de dominio | 10.11.10.10 (LUCKYTURKEY-DC) |
| Puerta de enlace | 10.11.10.1 |

## 3. Equipo afectado

| Campo | Valor | Fuente |
|---|---|---|
| IP | 10.11.10.147 | DHCP, Suricata |
| MAC | 00:12:f0:e5:17:43 | DHCP |
| Nombre de equipo | DESKTOP-5OMVI3L | DHCP, Kerberos |
| Usuario | edward.winslow | Kerberos |
| Inicio del tráfico RAT | 2026-11-10 18:22:07 UTC | Zeek http.log |

## 4. Cronología (UTC)

| Hora | Evento |
|---|---|
| 18:19:52 | El equipo obtiene la IP 10.11.10.147 por DHCP. |
| 18:21:49 | PowerShell solicita `hxxp://vericheckusgo[.]com/` (96.62.224[.]200) y descarga un script de 15.995 bytes (MD5 d7e43e75293e3687bb9eb50c46c3b796). |
| 18:21:59 | Descarga de `hxxp://96.62.224[.]200/5555.mp4` (6.045.311 bytes) con user-agent `Mozilla/5.0`. |
| 18:22:07 | Primera petición al C2 `93.152.209[.]36:443` (POST /fakeurl.htm). |
| 18:30:12 – 18:30:16 | Descargas de Windows Update. Sin relación con el incidente. |
| 20:24:25 | Última petición al C2 registrada en la captura. |

## 5. Análisis

### 5.1 Contenido de la captura

El PCAP se procesó con Zui, que genera los logs de Zeek y las alertas de Suricata. Los logs de Kerberos, SMB y DCE-RPC indican un entorno Windows con Active Directory. Los 524 registros sin campo `_path` corresponden a eventos de Suricata.

![Figura 1](img/01-resumen-logs-zeek.png)
*Figura 1. Recuento de registros por tipo de log.*

### 5.2 Alertas de Suricata

![Figura 2](img/02-alertas-suricata.png)
*Figura 2. Alertas agrupadas por firma y severidad.*

| Firma | Nº | Valoración |
|---|---|---|
| ET INFO NetSupport Remote Admin Checkin | 250 | Maliciosa. Beaconing del RAT. |
| ET POLICY HTTP traffic on port 443 (POST) | 250 | Maliciosa. Mismo tráfico que la anterior (coinciden hora, IPs y puertos). |
| ET INFO NetSupport Remote Admin Response | 4 | Maliciosa. Respuestas del C2. |
| ET INFO Windows Powershell User-Agent Usage / WindowsPowerShell/5.1 | 2 + 2 | Sospechosa. Corresponde a la descarga inicial. |
| ET INFO Packed Executable Download | 2 | Falso positivo (Windows Update, ver 5.6). |
| SURICATA Applayer, DNS malformed, Microsoft Connection Test | 14 | Ruido. |

Las firmas relacionadas con el incidente tienen severidad 3, la más baja. La priorización se hizo por volumen, periodicidad y correlación entre alertas, no por severidad.

### 5.3 Comunicación con el C2

Al ir el tráfico en claro, el log HTTP de Zeek muestra el contenido de las peticiones: método POST contra una IP sin dominio asociado, URI `/fakeurl.htm` (patrón conocido de NetSupport) y user-agent `NetSupport`. El uso del puerto 443 sin TLS permite al tráfico pasar por la regla de salida habitual de HTTPS.

![Figura 3](img/03-c2-peticiones-http.png)
*Figura 3. Peticiones HTTP hacia 93.152.209[.]36.*

![Figura 4](img/04-c2-primer-ultimo-contacto.png)
*Figura 4. Número de peticiones y primer/último contacto.*

Zeek registra 250 peticiones entre las 18:22:07 y las 20:24:25 (2 h 02 min), lo que da un intervalo medio de unos 30 segundos. En Wireshark aparecen 256 paquetes de petición; la diferencia se debe previsiblemente a retransmisiones TCP.

En VirusTotal la IP figura como maliciosa para 9 de 92 motores (Kaspersky, Fortinet y Forcepoint, entre otros) y tiene Community Score de -11. Está anunciada por AS58215 (Omniline Investment s.r.o.); el rango 93.152.209.0/24 está registrado en RIPE como asignación PA, con última modificación el 21/08/2026. Consulta del 14/12/2026.

![Figura 5](img/05-virustotal-ip-c2.png)
*Figura 5. Reputación de 93.152.209[.]36 en VirusTotal.*

### 5.4 Acceso inicial

![Figura 6](img/06-acceso-inicial-descargas.png)
*Figura 6. Peticiones HTTP a 96.62.224[.]200.*

La primera petición (18:21:49) se hace con el user-agent de WindowsPowerShell contra la raíz de `vericheckusgo[.]com`. Diez segundos después se descarga `5555.mp4` desde la misma IP y, ocho segundos más tarde, empieza el beaconing.

![Figura 7](img/07-hashes-ficheros.png)
*Figura 7. Ficheros transferidos desde 96.62.224[.]200 y sus hashes.*

En la pestaña Relations de la IP del C2, VirusTotal lista dos scripts de PowerShell que contactan con ella. Uno de ellos es el mismo fichero descargado en la captura:

| | Captura (Zeek) | VirusTotal |
|---|---|---|
| MD5 | d7e43e75293e3687bb9eb50c46c3b796 | d7e43e75293e3687bb9eb50c46c3b796 |
| SHA1 | 38689038d52b4716423c09473af5f420f1801b98 | 38689038d52b4716423c09473af5f420f1801b98 |
| Tamaño | 15.995 bytes | 15.995 bytes |

![Figura 8](img/08-virustotal-communicating-files.png)
*Figura 8. Ficheros relacionados con la IP del C2 en VirusTotal.*

El otro script (MD5 ba20b8ddc5d9f849d9953b0d6ef2c6d6) tiene valores SSDEEP y TLSH muy próximos, por lo que se trata de una variante. La muestra de la captura se vio por primera vez el 06/11/2026, cuatro días antes del incidente. El nombre `%2f` con el que figuran en VirusTotal es la barra `/` codificada, coherente con la descarga desde la raíz del dominio.

El nombre del dominio hace pensar en una página falsa de verificación que induce al usuario a ejecutar un comando de PowerShell, pero no hay evidencia en el tráfico que lo confirme.

### 5.5 Fichero 5555.mp4

![Figura 9](img/09-virustotal-5555mp4.png)
*Figura 9. 5555.mp4 en VirusTotal.*

Es un MP4 válido, sin detecciones (0/61), y la solución del ejercicio indica que no es malicioso por sí mismo. La hipótesis inicial de que contenía la carga del RAT se descartó. Por el momento en que se descarga y el user-agent mínimo, lo más probable es que lo pidiera el propio script, pero su función no ha podido determinarse.

### 5.6 Falso positivo: Windows Update

La alerta Packed Executable Download (18:30:16) tiene origen en 199.232.214[.]172.

![Figura 10](img/10-alerta-packed-executable.png)
*Figura 10. Alerta Packed Executable Download.*

Las peticiones a esa IP van dirigidas a `download.windowsupdate.com` y `au.download.windowsupdate.com`, con user-agents `Microsoft-Delivery-Optimization/10.1` y `Windows-Update-Agent`, y devuelven paquetes `x-dosexec` y `ms-cab-compressed`. Se trata de actualizaciones de Windows servidas por CDN.

![Figura 11](img/11-falso-positivo-windows-update.png)
*Figura 11. Peticiones a 199.232.214[.]172.*

### 5.7 Identificación del equipo y del usuario

![Figura 12](img/12-dhcp-victima.png)
*Figura 12. Concesión DHCP.*

![Figura 13](img/13-kerberos-usuario.png)
*Figura 13. Cuentas en el tráfico Kerberos.*

Las cuentas terminadas en `$` son cuentas de equipo. La única cuenta de usuario es edward.winslow. La versión en minúsculas del nombre (`desktop-5omvi3l`) confirma que el quinto carácter es la letra O y no un cero.

## 6. Indicadores de compromiso

| Tipo | Valor | Comentario |
|---|---|---|
| IP | 93.152.209[.]36 | C2 NetSupport RAT, 443/TCP en claro |
| URL | hxxp://93.152.209[.]36/fakeurl.htm | Beaconing |
| User-agent | NetSupport… | Cliente NetSupport Manager |
| Dominio | vericheckusgo[.]com | Alojamiento del script |
| IP | 96.62.224[.]200 | Servidor de descarga |
| URL | hxxp://vericheckusgo[.]com/ | Script PowerShell |
| URL | hxxp://96.62.224[.]200/5555.mp4 | Descargado por el script, no malicioso por sí mismo |
| SHA256 | 998778d2ccb8b0fea3c24388cc29b48f836167f63c452e24520683ea90596409 | Script descargado (MD5 d7e43e75…) |
| SHA256 | 5df712fea72f3c1ccb7847fa683eb62651d4fa78158a1059d654c9ee9b8e72d4 | Variante relacionada, no presente en la captura |
| SHA256 | 28982b1bb2c69394cb2fe0b77e1452f36ffc919f3af32ff4b74fb82cc42e2082 | 5555.mp4 |

## 7. MITRE ATT&CK

| Táctica | Técnica | Evidencia |
|---|---|---|
| Execution | T1059.001 PowerShell | User-agent de PowerShell en la descarga inicial |
| Execution | T1204 User Execution (probable) | Dominio con apariencia de página de verificación |
| Command and Control | T1105 Ingress Tool Transfer | Descarga del script y ficheros adicionales |
| Command and Control | T1219 Remote Access Software | NetSupport Manager utilizado como RAT |
| Command and Control | T1071.001 Web Protocols | Beaconing HTTP POST a /fakeurl.htm |

## 8. Recomendaciones

Contención:
- Aislar DESKTOP-5OMVI3L de la red.
- Bloquear 93.152.209[.]36, 96.62.224[.]200 y vericheckusgo[.]com en cortafuegos y proxy.
- Restablecer la contraseña de edward.winslow e invalidar sus sesiones.

Erradicación y recuperación:
- Adquisición forense del equipo antes de cualquier limpieza.
- Revisar persistencia de NetSupport (client32.exe, claves Run, tareas programadas).
- Reinstalar a partir de imagen corporativa.

Búsqueda en el resto de la organización:
- Consultar en SIEM y proxy otros equipos que hayan contactado con los IOC o con URIs /fakeurl.htm.
- Revisar en el controlador de dominio la actividad del usuario y del equipo a partir de las 18:21 UTC.

Mejora de la detección:
- Alertar sobre HTTP en claro hacia el puerto 443 y sobre user-agents de PowerShell hacia internet.
- Limitar PowerShell para usuarios estándar (AppLocker/WDAC, Constrained Language Mode) y habilitar Script Block Logging.
- Formación a usuarios sobre páginas que piden ejecutar comandos para "verificar" la navegación.

## 9. Limitaciones

- No se observa en el tráfico cómo se instaló el cliente de NetSupport. Pudo llegar por un canal cifrado o generarse desde el propio script; requiere análisis del script o del equipo.
- No es visible cómo llegó el usuario a ejecutar PowerShell.
- El análisis se basa solo en tráfico de red, sin telemetría del endpoint.

## 10. Validación

Las respuestas se compararon con la solución publicada del ejercicio. Coinciden la hora de inicio del tráfico RAT, la IP, la MAC, el nombre de equipo y el usuario. Este informe añade el análisis del C2 y su periodicidad, la correlación por hash con VirusTotal, el descarte del falso positivo de Windows Update y el mapeo a ATT&CK.

## 11. Conclusiones del ejercicio

- Las alertas del incidente tenían la severidad más baja; la severidad no sirve por sí sola para priorizar.
- Las 500 alertas principales correspondían a un único comportamiento, lo que muestra la importancia de correlacionar antes de escalar.
- El MP4 sin detecciones y el script con 22/58 formaban parte de la misma secuencia: el contexto aporta más que la puntuación de los antivirus.
- Dos hipótesis iniciales (el origen del ejecutable empaquetado y la función del MP4) tuvieron que corregirse al revisar los datos.

---

Carlos Gaudisa Molina 
