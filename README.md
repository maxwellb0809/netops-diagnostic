# 🌐 NetOps Diagnostic Tool CLI

Herramienta de línea de comandos (CLI) en **Python** para diagnosticar conectividad de red, resolución de nombres, latencia, exposición de puertos críticos y vigencia de certificados SSL/TLS en entornos híbridos o cloud.

## 🚀 Características
* **Resolución DNS (`checks/network.py`):** Resuelve direcciones IPv4/IPv6 y mide el tiempo de consulta (`lookup_ms`).
* **Diagnóstico ICMP (`checks/network.py`):** Ejecuta pruebas de ping para medir porcentaje de pérdida de paquetes y latencia promedio (`RTT`).
* **Escaneo de Puertos TCP (`checks/network.py`):** Verifica disponibilidad y latencia de conexión en puertos críticos (`22`, `80`, `443`, `3306` por defecto o configurables con `--ports`).
* **Verificación SSL/TLS (`checks/network.py`):** Inspecciona el certificado en el puerto `443`, calcula días restantes para expirar y genera alertas preventivas (`--ssl-warn-days`).
* **Automatización y Reportes (`netops.py`):** Acepta múltiples hosts por `--targets` o un archivo con `--file`, registra eventos en `reports/netops.log`, exporta reportes en `JSON` (`--export`) y retorna exit codes (`0` sin alertas, `1` con alertas).

## ⚡ Uso rápido
```bash
python netops.py --targets 8.8.8.8 github.com microsoft.com --log --export

👤 Autor
Max Perez — Estudiante de Ingeniería de Software enfocado en Infraestructura Cloud, Linux y Automatización.
