import argparse
import json
import os
import sys
from datetime import datetime

from checks.network import check_dns, check_icmp, check_ssl_expiry, check_tcp_ports


def load_targets(targets_arg, file_arg):
    hosts = []
    if targets_arg:
        for item in targets_arg:
            for part in item.split(","):
                cleaned = part.strip()
                if cleaned:
                    hosts.append(cleaned)
    if file_arg:
        with open(file_arg, "r", encoding="utf-8") as f:
            for line in f:
                cleaned = line.strip()
                if cleaned and not cleaned.startswith("#"):
                    hosts.append(cleaned)
    return list(dict.fromkeys(hosts))


def run_diagnostics(hosts, ports, ssl_warn_days):
    report = {
        "timestamp": datetime.now().isoformat(),
        "targets": {},
        "alerts": [],
    }

    print("=" * 64)
    print(" NETOPS DIAGNOSTIC TOOL - REPORTE DE RED Y CONECTIVIDAD")
    print("=" * 64)

    for host in hosts:
        print(f"\n[HOST: {host}]")

        dns = check_dns(host)
        if dns["resolved"]:
            ips_preview = ", ".join(dns["ips"][:3])
            print(f" - DNS       : [OK] {ips_preview} ({dns['lookup_ms']} ms)")
        else:
            print(f" - DNS       : [FAIL] {dns.get('error')}")
            report["alerts"].append(f"{host}: fallo de resolución DNS")

        icmp = check_icmp(host)
        if icmp["reachable"]:
            rtt = f"{icmp['avg_rtt_ms']} ms" if icmp["avg_rtt_ms"] is not None else "N/A"
            print(f" - ICMP Ping : [OK] pérdida {icmp['packet_loss_pct']}% | RTT prom: {rtt}")
            if icmp["packet_loss_pct"] > 0:
                report["alerts"].append(f"{host}: pérdida de paquetes ICMP ({icmp['packet_loss_pct']}%)")
        else:
            print(f" - ICMP Ping : [FAIL] {icmp['packet_loss_pct']}% pérdida")
            report["alerts"].append(f"{host}: sin respuesta ICMP")

        tcp_res = check_tcp_ports(host, ports=ports)
        open_ports = [f"{p} ({info['latency_ms']}ms)" for p, info in tcp_res.items() if info["open"]]
        closed_ports = [str(p) for p, info in tcp_res.items() if not info["open"]]
        print(f" - Puertos   : Abiertos [{', '.join(open_ports) if open_ports else 'ninguno'}] | Cerrados/Filtrados [{', '.join(closed_ports)}]")

        ssl_info = None
        if 443 in tcp_res and tcp_res[443]["open"]:
            ssl_info = check_ssl_expiry(host, port=443, warn_days=ssl_warn_days)
            if ssl_info["valid"]:
                status_tag = "WARN" if ssl_info["expiring_soon"] else "OK"
                print(f" - SSL (443) : [{status_tag}] vence {ssl_info['expires_on']} ({ssl_info['days_remaining']} días)")
                if ssl_info["expiring_soon"]:
                    report["alerts"].append(f"{host}: certificado SSL vence en {ssl_info['days_remaining']} días")
            else:
                print(f" - SSL (443) : [FAIL] {ssl_info.get('error')}")
                report["alerts"].append(f"{host}: problema SSL/TLS ({ssl_info.get('error')})")

        report["targets"][host] = {
            "dns": dns,
            "icmp": icmp,
            "tcp_ports": tcp_res,
            "ssl": ssl_info,
        }

    return report


def main():
    parser = argparse.ArgumentParser(description="NetOps Diagnostic Tool CLI")
    parser.add_argument("--targets", nargs="+", help="Lista de dominios o IPs (separados por espacio o coma)")
    parser.add_argument("--file", help="Ruta a archivo .txt con un dominio/IP por línea")
    parser.add_argument("--ports", nargs="+", type=int, default=[22, 80, 443, 3306], help="Puertos TCP a escanear")
    parser.add_argument("--ssl-warn-days", type=int, default=15, help="Días restantes para alertar expiración SSL")
    parser.add_argument("--log", action="store_true", help="Guarda resumen en reports/netops.log")
    parser.add_argument("--export", action="store_true", help="Exporta reporte JSON en reports/")
    args = parser.parse_args()

    hosts = load_targets(args.targets, args.file)
    if not hosts:
        hosts = ["1.1.1.1", "github.com", "portal.azure.com"]

    report = run_diagnostics(hosts, tuple(args.ports), args.ssl_warn_days)
    exit_code = 1 if report["alerts"] else 0

    os.makedirs("reports", exist_ok=True)
    if args.log:
        log_path = os.path.join("reports", "netops.log")
        with open(log_path, "a", encoding="utf-8") as lf:
            lf.write(f"{report['timestamp']} | hosts={len(hosts)} | alerts={len(report['alerts'])} | exit={exit_code}\n")
        print(f"\n[LOG] Registro añadido a {log_path}")

    if args.export:
        stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        json_path = os.path.join("reports", f"netops_{stamp}.json")
        with open(json_path, "w", encoding="utf-8") as jf:
            json.dump(report, jf, indent=2, ensure_ascii=False)
        print(f"[EXPORTADO] Reporte JSON guardado en: {json_path}")

    if report["alerts"]:
        print("\n[ALERTAS DETECTADAS]")
        for alert in report["alerts"]:
            print(f" - {alert}")

    print(f"[EXIT CODE] {exit_code}")
    print("=" * 64)
    sys.exit(exit_code)


if __name__ == "__main__":
    main()