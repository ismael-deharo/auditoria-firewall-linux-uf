# Implantación y Auditoría de un Firewall Perimetral en Linux con UFW

**Entorno Técnico:**
- **Sistema Operativo:** Ubuntu 24.04 LTS
- **Virtualización:** Docker & Docker Compose (`cap_add: NET_ADMIN`)
- **Cortafuegos:** UFW (backend `nf_tables` / Netfilter)
- **Servicios:** Nginx (`TCP/80`), OpenSSH Server (`TCP/22`)
- **Herramientas de Auditoría:** Nmap, `ss`, `dmesg`, `sysctl`, `nft`, `curl`, `netcat`

---

## 1. Objetivos y Planteamiento del Escenario

Una organización opera un servidor Linux conectado a su red local corporativa que aloja una intranet web (HTTP) y habilita tareas de administración remota (SSH). Para reducir la superficie de exposición del sistema, bloquear accesos administrativos no autorizados desde los puestos de los empleados y conservar evidencias auditables ante intentos de intrusión, se implanta un cortafuegos perimetral basado en UFW (*Uncomplicated Firewall*).

**Objetivos técnicos cubiertos:**
* Instalar, activar y auditar el estado de UFW sobre Ubuntu 24.04 LTS.
* Definir políticas predeterminadas restrictivas (`default deny`) y reglas granulares por IP, protocolo y puerto bajo el principio de mínimo privilegio.
* Validar el filtrado mediante pruebas de conectividad y escaneos activos con Nmap desde orígenes autorizados y no autorizados.
* Interpretar eventos de bloqueo registrados por el núcleo de Linux y analizar la traducción de reglas en `netfilter` y `nftables`.

**Topología de red (`192.168.10.0/24`):**
El entorno se despliega mediante contenedores Docker interconectados a través de una red puente privada (`laboratorio`, puerta de enlace en `192.168.10.1`), dotando a los nodos de la capacidad `NET_ADMIN` para gestionar sus propias interfaces y tablas de filtrado sin requerir modo privilegiado completo.

| Nodo / Contenedor | Sistema Operativo | Dirección IP y Máscara | Rol y Servicios Desplegados |
| :--- | :--- | :--- | :--- |
| `firewall-servidor` | Ubuntu 24.04 LTS | `192.168.10.20/24` (`eth0`) | Servidor web (Nginx en `TCP/80`), administración remota (OpenSSH en `TCP/22`) y cortafuegos UFW sobre backend `nftables`. |
| `firewall-cliente` | Ubuntu 24.04 LTS | `192.168.10.10/24` (Alias temporal: `192.168.10.50/24`) | Puesto de administración autorizado para SSH y nodo auditor para pruebas de conectividad y escaneo (`nmap`). |
| `host` (Anfitrión) | Ubuntu Linux | Interfaz bridge Docker (`192.168.10.1`) | Ejecuta Docker Compose y recoge en su búfer los eventos de red emitidos por el kernel compartido. |

---

## 2. Fase 1: Despliegue del Laboratorio Docker

En el equipo anfitrión se comprueba que la subred `192.168.10.0/24` no colisiona con ninguna interfaz física ni túnel VPN activo, y se crea el directorio de trabajo con el manifiesto `compose.yaml`:

```bash
ip route | grep 192.168.10
mkdir -p ~/practica-ufw && cd ~/practica-ufw

cat <<EOF> compose.yaml
services:
  servidor:
    image: ubuntu:24.04
    container_name: firewall-servidor
    command: sleep infinity
    cap_add:
      - NET_ADMIN
    networks:
      laboratorio:
        ipv4_address: 192.168.10.20

  cliente:
    image: ubuntu:24.04
    container_name: firewall-cliente
    command: sleep infinity
    cap_add:
      - NET_ADMIN
    networks:
      laboratorio:
        ipv4_address: 192.168.10.10

networks:
  laboratorio:
    driver: bridge
    ipam:
      config:
        - subnet: 192.168.10.0/24
EOF
```

* `command: sleep infinity`: Mantiene ambos contenedores activos en segundo plano para abrir sesiones interactivas.
* `cap_add: - NET_ADMIN`: Concede permisos administrativos sobre el espacio de nombres de red (*network namespace*) de cada contenedor para manipular reglas de Netfilter/UFW y asignar direcciones IP secundarias.

Despliegue de la red, arranque de contenedores y apertura de sesiones interactivas:

```bash
docker compose up -d
docker compose ps

# Consola 1: Servidor
docker exec -it firewall-servidor bash

# Consola 2: Cliente
docker exec -it firewall-cliente bash
```

---

## 3. Fase 2: Preparación de Servicios y Comprobación Inicial

Las imágenes oficiales de contenedor `ubuntu:24.04` son minimalistas y carecen de `systemd` como proceso inicial (PID 1). En `firewall-servidor` se instalan los paquetes requeridos y se arrancan los demonios manualmente:

```bash
apt update && apt install -y nginx ufw openssh-server iproute2 iputils-ping rsyslog nftables
nginx
service ssh start
```

Verificación de sockets en escucha, filtrando el aviso de lectura de *cgroups* de Docker (`2>/dev/null`) y el resolver DNS interno (`127.0.0.11`):

```bash
ss -tulpen 2>/dev/null | grep -v 127.0.0.11
```

Salida esperada:
```text
Netid State  Recv-Q Send-Q Local Address:Port Peer Address:Port Process
tcp   LISTEN 0      128          0.0.0.0:22        0.0.0.0:*    users:(("sshd",pid=29,fd=3))
tcp   LISTEN 0      511          0.0.0.0:80        0.0.0.0:*    users:(("nginx",pid=16,fd=5))
tcp   LISTEN 0      128             [::]:22           [::]:*    users:(("sshd",pid=29,fd=4))
tcp   LISTEN 0      511             [::]:80           [::]:*    users:(("nginx",pid=16,fd=6))
```

En `firewall-cliente` se instalan las herramientas de red y auditoría, comprobando la conectividad ICMP y HTTP previa al filtrado:

```bash
apt update && apt install -y nmap curl iproute2 iputils-ping openssh-client netcat-openbsd
ip -br a
ping -c 3 192.168.10.20
curl -I [http://192.168.10.20](http://192.168.10.20)
```

---

## 4. Fase 3: Políticas Predeterminadas y Reglas de UFW

Antes de activar el cortafuegos (`ufw status verbose` → `Status: inactive`), se definen las políticas predeterminadas en `firewall-servidor` para evitar la pérdida de acceso administrativo:

```bash
ufw status verbose
ufw default deny incoming
ufw default allow outgoing
```

* **`default deny incoming`**: Impone un modelo de cierre total por defecto. Todo paquete entrante que no coincida con una regla de autorización explícita se descarta silenciosamente (`DROP`), reduciendo al mínimo la superficie de exposición.
* **`default allow outgoing`**: Autoriza el tráfico originado desde el propio servidor hacia redes locales o externas, garantizando la resolución DNS (`UDP/TCP 53`), sincronización horaria (NTP) y descarga de actualizaciones mediante `apt`.

Implantación de las reglas granulares de la política corporativa, activación del registro de auditoría y puesta en marcha del servicio:

```bash
ufw allow from 192.168.10.0/24 to any port 80 proto tcp
ufw allow from 192.168.10.10 to any port 22 proto tcp
ufw logging medium
ufw enable
ufw status numbered
```

Salida de verificación:
```text
Status: active

     To                         Action      From
     --                         ------      ----
[ 1] 80/tcp                     ALLOW IN    192.168.10.0/24
[ 2] 22/tcp                     ALLOW IN    192.168.10.10
```

| Regla UFW | Tráfico Permitido | Tráfico Bloqueado | Justificación de Seguridad |
| :--- | :--- | :--- | :--- |
| `[1] 80/tcp ALLOW IN 192.168.10.0/24` | Peticiones HTTP entrantes hacia `TCP/80` procedentes de cualquier host en `192.168.10.0/24`. | Peticiones HTTP originadas fuera del segmento local de la empresa. | Permite a todos los empleados consultar la intranet sin exponer el servicio fuera de la red local. |
| `[2] 22/tcp ALLOW IN 192.168.10.10` | Conexiones SSH entrantes hacia `TCP/22` iniciadas exclusivamente desde `192.168.10.10`. | Intentos de conexión SSH desde el resto de puestos de `192.168.10.0/24` y redes externas. | Aplica el principio de mínimo privilegio sobre la administración remota, frenando ataques de fuerza bruta desde equipos comprometidos. |

---

## 5. Fase 4: Auditoría Activa del Firewall con Nmap

Para verificar el comportamiento del cortafuegos desde dos orígenes distintos sin desplegar un tercer contenedor, se ejecuta primero un escaneo TCP Connect (`-sT`) desde la IP autorizada (`192.168.10.10`) y posteriormente un escaneo SYN (`-sS`) simulando un puesto no autorizado (`192.168.10.50`) mediante un alias IP en `firewall-cliente`:

```bash
# 1. Escaneo desde origen autorizado (192.168.10.10)
nmap -sT -p 22,80,443 192.168.10.20

# 2. Asignación de IP secundaria y escaneo desde origen no autorizado (192.168.10.50)
ip addr add 192.168.10.50/24 dev eth0
nmap -sS -e eth0 -S 192.168.10.50 -Pn -p 22,80,443 192.168.10.20
```

**Parámetros técnicos empleados:**
* `ip addr add 192.168.10.50/24 dev eth0`: Registra la IP secundaria en la interfaz virtual del cliente para que el servidor resuelva su dirección MAC mediante ARP y devuelva las respuestas.
* `-sS`: Ejecuta un escaneo SYN (*half-open*) mediante paquetes crudos, necesario para suplantar la IP de origen con `-S 192.168.10.50` a través de `-e eth0`.
* `-Pn`: Omite la fase previa de descubrimiento por ping.

| Puerto / Protocolo | Esperado (`192.168.10.10`) | Observado (`192.168.10.10`) | Esperado (`192.168.10.50`) | Observado (`192.168.10.50`) |
| :--- | :--- | :--- | :--- | :--- |
| `22/tcp` (SSH) | `open` | `open` | `filtered` | `filtered` |
| `80/tcp` (HTTP) | `open` | `open` | `open` | `open` |
| `443/tcp` (HTTPS) | `filtered` | `filtered` | `filtered` | `filtered` |

**Interpretación de estados de puerto en Nmap:**
* **`open` (Abierto):** El cortafuegos permite el paso hacia el puerto destino y existe un demonio escuchando activamente (`sshd` en el 22 desde `.10`, `nginx` en el 80 desde toda la subred), que responde con un segmento `SYN/ACK`.
* **`closed` (Cerrado):** El paquete atraviesa el firewall y alcanza la pila TCP/IP del servidor, pero no hay ninguna aplicación escuchando en ese puerto; el sistema responde con un paquete `TCP RST`.
* **`filtered` (Filtrado):** UFW intercepta el paquete y lo descarta silenciosamente (`DROP`) conforme a la política predeterminada (puerto 443 sin regla de permiso, o puerto 22 desde `.50`). Al no recibir respuesta, Nmap agota el tiempo de espera.

---

## 6. Fase 5: Registro y Análisis Forense de Eventos del Firewall

En `firewall-cliente` se fuerza un intento real de conexión SSH vinculando el cliente a la IP no autorizada con `-b` (*bind address*) y se elimina después la IP temporal:

```bash
ssh -b 192.168.10.50 -o ConnectTimeout=3 root@192.168.10.20
ip addr del 192.168.10.50/24 dev eth0
```

**Comportamiento del registro en entornos Docker:**
Al consultar `journalctl -k | grep UFW` o `/var/log/ufw.log` dentro de `firewall-servidor`, no se muestran registros porque los contenedores comparten el kernel del anfitrión y carecen de acceso directo al diario del núcleo. Por aislamiento de seguridad, Linux bloquea por defecto que los *namespaces* de red de los contenedores vuelquen mensajes de Netfilter en el búfer del host (`net.netfilter.nf_log_all_netns=0`).

Para auditar los eventos en el anfitrión, se habilita temporalmente el parámetro del kernel, se repite el intento bloqueado, se extraen las trazas y se restaura el valor seguro:

```bash
# En el host anfitrión
sudo sysctl -w net.netfilter.nf_log_all_netns=1

# (Ejecutar intento SSH bloqueado desde firewall-cliente)

sudo dmesg | grep UFW | tail -n 5
sudo sysctl -w net.netfilter.nf_log_all_netns=0
```

Traza capturada en el búfer del núcleo:
```text
[3534.066648] [UFW BLOCK] IN=eth0 OUT= MAC=9a:d3:cf:85:42:a4:e6:8b:dd:6b:3c:f5:08:00 SRC=192.168.10.50 DST=192.168.10.20 LEN=60 TOS=0x10 PREC=0x00 TTL=64 ID=7745 DF PROTO=TCP SPT=49819 DPT=22 WINDOW=64240 RES=0x00 SYN URGP=0
```

| Campo del Evento | Valor Observado | Significado e Interpretación Forense |
| :--- | :--- | :--- |
| Marca de tiempo y acción | `[3534.066648] [UFW BLOCK]` | Instante del kernel en segundos desde el arranque y acción de bloqueo ejecutada por el cortafuegos. |
| Interfaz de entrada | `IN=eth0` (`OUT=` vacío) | Tráfico entrante recibido por la interfaz virtual `eth0` del servidor (no tráfico reenviado). |
| Direcciones MAC | `9a:d3:cf:85:42:a4` + `e6:8b:dd:6b:3c:f5` | Direcciones físicas de capa 2 (Ethernet) del servidor destino y del cliente origen en el segmento virtual. |
| IP de origen (`SRC`) | `192.168.10.50` | Dirección IP del puesto no autorizado que intentó iniciar la sesión administrativa. |
| IP de destino (`DST`) | `192.168.10.20` | Dirección IP del servidor protegido objetivo de la conexión. |
| Puertos (`SPT` / `DPT`) | `SPT=49819` → `DPT=22` | Puerto efímero origen del cliente (`49819`) dirigido al puerto destino SSH (`22`) con bandera `SYN`. |

---

## 7. Fase 6: Arquitectura Interna — Netfilter y nftables debajo de UFW

En Ubuntu 24.04 LTS, UFW actúa como interfaz de alto nivel sobre `iptables-nft`, traduciendo las reglas hacia el subsistema `nftables` del núcleo. Inspección en `firewall-servidor`:

```bash
iptables --version
nft list ruleset | grep -E "table ip filter|chain (INPUT|ufw-user-input)|policy drop|dport (22|80)"
```

Salida verificada:
```text
iptables v1.8.10 (nf_tables)

table ip filter {
	chain INPUT {
		type filter hook input priority filter; policy drop;
	}
	chain ufw-user-input {
		ip saddr 192.168.10.0/24 tcp dport 80 counter packets 2 bytes 104 accept
		ip saddr 192.168.10.10 tcp dport 22 counter packets 1 bytes 60 accept
	}
}
```

Disponer de una capa de abstracción como UFW frente a reglas de bajo nivel reduce errores humanos de sintaxis, garantiza la carga ordenada de reglas estructurales imprescindibles (tráfico loopback en `lo`, seguimiento de estados `ESTABLISHED,RELATED` y descarte de paquetes `INVALID`) y mantiene sincronizadas las tablas para IPv4 e IPv6.

---

## 8. Revisión Técnica de Seguridad

* **Conexiones entrantes vs. salientes:** Una conexión entrante (`incoming`) es iniciada por un equipo externo hacia un puerto local del servidor (petición HTTP a `TCP/80`). Una conexión saliente (`outgoing`) se origina en un proceso local hacia el exterior (`apt update` consultando repositorios).
* **Ventaja de `default deny incoming`:** Impone cierre total por defecto. Cualquier servicio instalado accidentalmente o puerto abierto tras una actualización queda bloqueado automáticamente frente a la red hasta que se autorice mediante una regla explícita.
* **Restricción de SSH por IP única:** SSH otorga control administrativo completo. Abrir el puerto `22` a toda la subred (`192.168.10.0/24`) permitiría que cualquier equipo comprometido por malware lanzara ataques de fuerza bruta o explotara vulnerabilidades. Limitarlo a `192.168.10.10` aísla la administración en un único puesto controlado.
* **Diferencia entre `closed` y `filtered` en Nmap:** Un puerto `closed` indica que el paquete atravesó el firewall hasta la pila TCP/IP del servidor sin encontrar un proceso escuchando, recibiendo un paquete `TCP RST`. Un puerto `filtered` significa que el firewall descartó el paquete silenciosamente (`DROP`) sin respuesta, provocando un agotamiento de tiempo en Nmap.
* **Utilidad forense de los registros:** Permiten auditar intentos de intrusión, detectar escaneos de reconocimiento y depurar fallos de conectividad. En las trazas se identifican la acción (`UFW BLOCK`), IP origen (`SRC`), IP destino (`DST`), protocolo y bandera (`PROTO=TCP`, `SYN`) y puerto atacado (`DPT=22`).
* **Riesgos de reglas excesivamente restrictivas y diagnóstico:** Activar `default deny incoming` antes de autorizar la IP administrativa bloquea el acceso SSH del administrador; bloquear el tráfico saliente impide resolver DNS (`53`) y actualizar paquetes. Para diagnosticar bloqueos causados por el cortafuegos se inspeccionan los eventos en tiempo real (`dmesg | grep UFW` o `journalctl -k`) o se desactiva temporalmente desde consola local (`ufw disable`) para aislar la causa.
* **Aporte de UFW frente a reglas de bajo nivel:** Gestionar `nftables` o `iptables` directamente exige controlar prioridades de cadenas, seguimiento de estados (`conntrack`) y duplicar reglas para IPv4 e IPv6. UFW abstrae esa complejidad en comandos breves, legibles y auditables.

---

## 9. Conclusiones

Asegurar un servidor Linux no consiste en bloquear comunicaciones de forma indiscriminada, sino en aplicar con rigor el principio de mínimo privilegio: exponer exclusivamente los servicios necesarios para la operativa de la organización (HTTP para la red interna) y restringir los canales críticos de administración (SSH limitado a la IP del administrador). La validación activa mediante Nmap y la auditoría de los eventos emitidos por el kernel confirman que las políticas declaradas en UFW se traducen de forma efectiva en reglas de filtrado dentro de Netfilter/`nftables`.
