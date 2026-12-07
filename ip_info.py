#!/usr/bin/env python3
"""
IP Information Gatherer - Coleta TODAS as informações possíveis sobre um IP
Uso: python ip_info.py [IP]
Exemplo: python ip_info.py 8.8.8.8
"""

import requests
import json
import sys
import subprocess
import socket
import whois
import dns.resolver
from datetime import datetime
import time
import os
from typing import Dict, Any, List, Optional

class IPInfoGatherer:
    def __init__(self, ip: str):
        self.ip = ip
        self.results = {
            "ip": ip,
            "timestamp": datetime.now().isoformat(),
            "data": {}
        }
        
    def get_whois_info(self) -> Dict:
        """Obtém informações WHOIS do IP"""
        try:
            import whois
            # Para IPs, usamos whois. whois não funciona diretamente com IPs
            # Então vamos usar uma abordagem alternativa
            return {"error": "WHOIS para IPs não suportado diretamente"}
        except:
            return {"error": "Módulo whois não instalado"}

    def get_ipinfo(self) -> Dict:
        """Usa ipinfo.io API"""
        try:
            response = requests.get(f"https://ipinfo.io/{self.ip}/json", timeout=10)
            if response.status_code == 200:
                return response.json()
            return {"error": f"Status code: {response.status_code}"}
        except Exception as e:
            return {"error": str(e)}

    def get_ip_api(self) -> Dict:
        """Usa ip-api.com API"""
        try:
            response = requests.get(f"http://ip-api.com/json/{self.ip}?fields=status,message,country,countryCode,region,regionName,city,zip,lat,lon,timezone,isp,org,as,asname,reverse,mobile,proxy,hosting,query", timeout=10)
            if response.status_code == 200:
                return response.json()
            return {"error": f"Status code: {response.status_code}"}
        except Exception as e:
            return {"error": str(e)}

    def get_ipgeolocation(self) -> Dict:
        """Usa ipgeolocation.io API (gratuita, precisa de chave)"""
        try:
            # Versão sem chave (limitada)
            response = requests.get(f"https://api.ipgeolocation.io/ipgeo?ip={self.ip}", timeout=10)
            if response.status_code == 200:
                return response.json()
            return {"error": f"Status code: {response.status_code}"}
        except Exception as e:
            return {"error": str(e)}

    def get_abuseipdb(self) -> Dict:
        """Verifica se o IP é reportado como abusivo"""
        try:
            # API gratuita sem chave tem limites
            response = requests.get(f"https://api.abuseipdb.com/api/v2/check?ipAddress={self.ip}", 
                                   headers={"Accept": "application/json"},
                                   timeout=10)
            if response.status_code == 200:
                return response.json()
            return {"error": f"Status code: {response.status_code}"}
        except Exception as e:
            return {"error": str(e)}

    def get_ipqualityscore(self) -> Dict:
        """Usa ipqualityscore.com API"""
        try:
            # Sem chave, apenas demonstração
            return {"error": "API key necessária"}
        except Exception as e:
            return {"error": str(e)}

    def get_virustotal(self) -> Dict:
        """Verifica o IP no VirusTotal"""
        try:
            # VirusTotal API requer chave
            return {"error": "API key necessária"}
        except Exception as e:
            return {"error": str(e)}

    def get_shodan(self) -> Dict:
        """Usa Shodan API para informações de portas"""
        try:
            # Shodan API requer chave
            return {"error": "API key necessária"}
        except Exception as e:
            return {"error": str(e)}

    def reverse_dns(self) -> Dict:
        """Faz reverse DNS lookup"""
        try:
            hostname = socket.gethostbyaddr(self.ip)[0]
            return {"hostname": hostname}
        except:
            return {"hostname": None}

    def get_ip_data(self) -> Dict:
        """Coleta todas as informações possíveis usando APIs públicas"""
        print(f"\n🔍 Coletando informações para o IP: {self.ip}\n")
        print("-" * 60)

        # Coleta de dados
        print("📡 Buscando dados de múltiplas fontes...")
        
        data = {}
        
        # 1. Reverse DNS
        print("  ↳ Reverse DNS...")
        data["reverse_dns"] = self.reverse_dns()
        
        # 2. ipinfo.io
        print("  ↳ ipinfo.io...")
        data["ipinfo"] = self.get_ipinfo()
        
        # 3. ip-api.com
        print("  ↳ ip-api.com...")
        data["ip_api"] = self.get_ip_api()
        
        # 4. Abuso (AbuseIPDB)
        print("  ↳ AbuseIPDB...")
        data["abuse"] = self.get_abuseipdb()
        
        # 5. ipgeolocation (tentativa)
        print("  ↳ ipgeolocation.io...")
        data["ipgeolocation"] = self.get_ipgeolocation()
        
        # 6. Comandos de sistema
        print("  ↳ Comandos de sistema...")
        data["system"] = self.get_system_info()
        
        # 7. Ping e latência
        print("  ↳ Teste de ping...")
        data["ping"] = self.ping_ip()
        
        # 8. Traceroute
        print("  ↳ Traceroute...")
        data["traceroute"] = self.traceroute_ip()
        
        # 9. Portas comuns (scan básico)
        print("  ↳ Scan de portas comuns...")
        data["ports"] = self.scan_common_ports()
        
        print("✅ Coleta concluída!\n")
        print("-" * 60)
        
        return data

    def get_system_info(self) -> Dict:
        """Informações do sistema sobre o IP"""
        info = {}
        try:
            # Tenta ping
            ping_result = subprocess.run(['ping', '-c', '1', '-W', '2', self.ip], 
                                       capture_output=True, text=True, timeout=5)
            info["pingable"] = ping_result.returncode == 0
        except:
            info["pingable"] = False
            
        try:
            # Tenta DNS
            dns_result = subprocess.run(['dig', '+short', self.ip], 
                                      capture_output=True, text=True, timeout=5)
            info["dns_records"] = dns_result.stdout.strip().split('\n') if dns_result.stdout else []
        except:
            info["dns_records"] = []
            
        try:
            # Tenta nslookup
            nslookup = subprocess.run(['nslookup', self.ip], 
                                    capture_output=True, text=True, timeout=5)
            info["nslookup"] = nslookup.stdout.strip()
        except:
            info["nslookup"] = None
            
        return info

    def ping_ip(self) -> Dict:
        """Testa ping para o IP"""
        try:
            # Windows e Linux
            if os.name == 'nt':
                cmd = ['ping', '-n', '4', '-w', '2000', self.ip]
            else:
                cmd = ['ping', '-c', '4', '-W', '2', self.ip]
                
            result = subprocess.run(cmd, capture_output=True, text=True, timeout=10)
            return {
                "success": result.returncode == 0,
                "output": result.stdout.strip(),
                "error": result.stderr.strip() if result.stderr else None
            }
        except Exception as e:
            return {"success": False, "error": str(e)}

    def traceroute_ip(self) -> Dict:
        """Faz traceroute para o IP"""
        try:
            # Windows e Linux
            if os.name == 'nt':
                cmd = ['tracert', '-d', '-h', '15', self.ip]
            else:
                cmd = ['traceroute', '-n', '-m', '15', self.ip]
                
            result = subprocess.run(cmd, capture_output=True, text=True, timeout=30)
            return {
                "success": result.returncode == 0,
                "output": result.stdout.strip(),
                "error": result.stderr.strip() if result.stderr else None
            }
        except Exception as e:
            return {"success": False, "error": str(e)}

    def scan_common_ports(self) -> Dict:
        """Scan de portas comuns"""
        common_ports = {
            20: "FTP Data",
            21: "FTP",
            22: "SSH",
            23: "Telnet",
            25: "SMTP",
            53: "DNS",
            80: "HTTP",
            110: "POP3",
            111: "RPC",
            135: "RPC",
            139: "NetBIOS",
            143: "IMAP",
            443: "HTTPS",
            445: "SMB",
            993: "IMAPS",
            995: "POP3S",
            1723: "PPTP",
            3306: "MySQL",
            3389: "RDP",
            5432: "PostgreSQL",
            5900: "VNC",
            6379: "Redis",
            8080: "HTTP-Alt",
            8443: "HTTPS-Alt",
            27017: "MongoDB",
            9200: "Elasticsearch"
        }
        
        open_ports = []
        closed_ports = []
        filtered_ports = []
        
        for port, service in common_ports.items():
            try:
                sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                sock.settimeout(1)
                result = sock.connect_ex((self.ip, port))
                sock.close()
                
                if result == 0:
                    open_ports.append({"port": port, "service": service})
                elif result == 111:
                    filtered_ports.append({"port": port, "service": service})
                else:
                    closed_ports.append({"port": port, "service": service})
            except:
                filtered_ports.append({"port": port, "service": service})
        
        return {
            "open": open_ports,
            "closed": closed_ports,
            "filtered": filtered_ports,
            "total_scanned": len(common_ports)
        }

    def format_output(self, data: Dict) -> str:
        """Formata a saída de forma legível"""
        output = []
        output.append("=" * 80)
        output.append(f"🔍 RELATÓRIO COMPLETO DO IP: {self.ip}")
        output.append("=" * 80)
        output.append(f"📅 Data/Hora: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
        output.append("")
        
        # Reverse DNS
        if "reverse_dns" in data and data["reverse_dns"].get("hostname"):
            output.append("🌐 REVERSE DNS:")
            output.append(f"  Hostname: {data['reverse_dns']['hostname']}")
            output.append("")
        
        # ipinfo
        if "ipinfo" in data and "error" not in data["ipinfo"]:
            ipinfo = data["ipinfo"]
            output.append("📡 IPINFO.IO:")
            output.append(f"  IP: {ipinfo.get('ip', 'N/A')}")
            output.append(f"  Hostname: {ipinfo.get('hostname', 'N/A')}")
            output.append(f"  Cidade: {ipinfo.get('city', 'N/A')}")
            output.append(f"  Região: {ipinfo.get('region', 'N/A')}")
            output.append(f"  País: {ipinfo.get('country', 'N/A')}")
            output.append(f"  Localização: {ipinfo.get('loc', 'N/A')}")
            output.append(f"  Org: {ipinfo.get('org', 'N/A')}")
            output.append(f"  ISP: {ipinfo.get('isp', 'N/A')}")
            output.append(f"  Timezone: {ipinfo.get('timezone', 'N/A')}")
            output.append(f"  ASN: {ipinfo.get('asn', {}).get('asn', 'N/A')}")
            output.append(f"  ASN Name: {ipinfo.get('asn', {}).get('name', 'N/A')}")
            output.append("")
        
        # ip-api
        if "ip_api" in data and data["ip_api"].get("status") == "success":
            ipapi = data["ip_api"]
            output.append("📍 IP-API.COM:")
            output.append(f"  Status: {ipapi.get('status', 'N/A')}")
            output.append(f"  País: {ipapi.get('country', 'N/A')} ({ipapi.get('countryCode', 'N/A')})")
            output.append(f"  Região: {ipapi.get('regionName', 'N/A')} ({ipapi.get('region', 'N/A')})")
            output.append(f"  Cidade: {ipapi.get('city', 'N/A')}")
            output.append(f"  ZIP: {ipapi.get('zip', 'N/A')}")
            output.append(f"  Lat/Lon: {ipapi.get('lat', 'N/A')} / {ipapi.get('lon', 'N/A')}")
            output.append(f"  Timezone: {ipapi.get('timezone', 'N/A')}")
            output.append(f"  ISP: {ipapi.get('isp', 'N/A')}")
            output.append(f"  Org: {ipapi.get('org', 'N/A')}")
            output.append(f"  AS: {ipapi.get('as', 'N/A')}")
            output.append(f"  ASN Name: {ipapi.get('asname', 'N/A')}")
            output.append(f"  Mobile: {ipapi.get('mobile', False)}")
            output.append(f"  Proxy: {ipapi.get('proxy', False)}")
            output.append(f"  Hosting: {ipapi.get('hosting', False)}")
            output.append("")
        
        # AbuseIPDB
        if "abuse" in data and "error" not in data["abuse"]:
            abuse = data["abuse"].get("data", {})
            output.append("🚫 ABUSEIPDB:")
            output.append(f"  Score de Abuso: {abuse.get('abuseConfidenceScore', 'N/A')}%")
            output.append(f"  País: {abuse.get('countryCode', 'N/A')}")
            output.append(f"  ISP: {abuse.get('isp', 'N/A')}")
            output.append(f"  Domínio: {abuse.get('domain', 'N/A')}")
            output.append(f"  Total Reports: {abuse.get('totalReports', 'N/A')}")
            output.append(f"  Último Reporte: {abuse.get('lastReportedAt', 'N/A')}")
            output.append("")
        
        # Portas
        if "ports" in data:
            ports = data["ports"]
            output.append("🔌 PORTAS ABERTAS:")
            if ports["open"]:
                for port in ports["open"]:
                    output.append(f"  ✅ {port['port']} - {port['service']}")
            else:
                output.append("  ❌ Nenhuma porta comum aberta")
            output.append("")
            output.append(f"  📊 Total escaneado: {ports['total_scanned']} portas")
            output.append(f"  📈 Abertas: {len(ports['open'])}")
            output.append(f"  📉 Fechadas: {len(ports['closed'])}")
            output.append(f"  🔒 Filtradas: {len(ports['filtered'])}")
            output.append("")
        
        # Ping
        if "ping" in data:
            ping = data["ping"]
            output.append("📶 PING:")
            output.append(f"  Status: {'✅ Sucesso' if ping.get('success') else '❌ Falha'}")
            if ping.get('output'):
                output.append("  Output:")
                for line in ping['output'].split('\n')[:5]:
                    output.append(f"    {line}")
            output.append("")
        
        # Traceroute
        if "traceroute" in data and data["traceroute"].get("success"):
            traceroute = data["traceroute"]
            output.append("🔄 TRACEROUTE:")
            if traceroute.get('output'):
                lines = traceroute['output'].split('\n')
                for i, line in enumerate(lines[:15], 1):
                    output.append(f"  {i:2d}. {line}")
            output.append("")
        
        # Informações do sistema
        if "system" in data:
            system = data["system"]
            output.append("💻 INFORMAÇÕES DO SISTEMA:")
            output.append(f"  Pingável: {system.get('pingable', False)}")
            if system.get('dns_records'):
                output.append("  DNS Records:")
                for record in system['dns_records'][:5]:
                    output.append(f"    {record}")
            output.append("")
        
        output.append("=" * 80)
        output.append("📋 DADOS BRUTOS (JSON):")
        output.append(json.dumps(data, indent=2, ensure_ascii=False))
        output.append("=" * 80)
        
        return "\n".join(output)

    def save_to_file(self, data: Dict):
        """Salva os dados em um arquivo"""
        filename = f"ip_info_{self.ip}_{datetime.now().strftime('%Y%m%d_%H%M%S')}.json"
        try:
            with open(filename, 'w', encoding='utf-8') as f:
                json.dump(data, f, indent=2, ensure_ascii=False)
            print(f"\n💾 Dados salvos em: {filename}")
        except Exception as e:
            print(f"\n❌ Erro ao salvar arquivo: {e}")

def main():
    # Verifica argumentos
    if len(sys.argv) < 2:
        print("Uso: python ip_info.py [IP]")
        print("Exemplo: python ip_info.py 8.8.8.8")
        print("Exemplo: python ip_info.py google.com")
        sys.exit(1)
    
    # Obtém o IP ou hostname
    target = sys.argv[1]
    
    # Resolve hostname para IP se necessário
    try:
        ip = socket.gethostbyname(target)
        print(f"🔍 Resolvendo {target} -> {ip}")
    except:
        print(f"❌ Erro: Não foi possível resolver {target}")
        sys.exit(1)
    
    # Cria o gatherer e coleta dados
    gatherer = IPInfoGatherer(ip)
    data = gatherer.get_ip_data()
    
    # Adiciona o IP original e alvo
    data["target"] = target
    data["resolved_ip"] = ip
    
    # Formata e exibe a saída
    output = gatherer.format_output(data)
    print(output)
    
    # Salva em arquivo
    gatherer.save_to_file(data)
    
    # Salva também o texto em arquivo
    with open(f"ip_info_{ip}_{datetime.now().strftime('%Y%m%d_%H%M%S')}.txt", 'w', encoding='utf-8') as f:
        f.write(output)

if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("\n\n⚠️ Processo interrompido pelo usuário")
        sys.exit(0)
    except Exception as e:
        print(f"\n❌ Erro inesperado: {e}")
        sys.exit(1)