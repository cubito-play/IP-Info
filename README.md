# IP Info

Ferramenta de linha de comando em Python para coletar e exibir informações públicas sobre um endereço IP ou hostname.

O programa aceita um IP ou nome de domínio, resolve o domínio para seu endereço IP, consulta diferentes fontes e executa verificações locais de rede. Ao final, exibe um relatório no terminal e gera arquivos JSON e texto no diretório atual.

## Recursos

- Resolve hostnames para endereços IP.
- Consulta `ipinfo.io` e `ip-api.com`.
- Consulta informações geográficas pela `ipgeolocation.io`.
- Verifica o endereço na `AbuseIPDB`.
- Faz reverse DNS.
- Testa conectividade com `ping`.
- Executa `traceroute`/`tracert`.
- Verifica uma lista de portas comuns.
- Exibe os dados brutos em JSON.
- Salva o resultado em arquivos `.json` e `.txt`.

## Requisitos

- Python 3.8 ou superior.
- Conexão com a internet.
- Utilitários `ping` e `tracert` no Windows, ou `ping` e `traceroute` no Linux/macOS.
- Dependências Python:

```text
requests
python-whois
dnspython
```

## Instalação

No terminal, entre na pasta do projeto e instale as dependências:

```powershell
python -m pip install requests python-whois dnspython
```

## Uso

```powershell
python ip_info.py <IP_OU_HOSTNAME>
```

Exemplos:

```powershell
python ip_info.py 8.8.8.8
python ip_info.py google.com
```

## Saída

O relatório é mostrado no terminal e dividido em:

- resolução do hostname;
- dados geográficos e de rede;
- reverse DNS;
- score de abuso;
- portas abertas, fechadas e filtradas;
- resultado do ping;
- rota de traceroute;
- dados brutos em JSON.

Os arquivos são criados na pasta em que o comando foi executado, com nomes semelhantes a:

```text
ip_info_8.8.8.8_20261207_084718.json
ip_info_8.8.8.8_20261207_084718.txt
```

## APIs e limites

Algumas integrações usam serviços públicos e estão sujeitas a limites de uso. Atualmente, o script tenta consultar:

- `ipinfo.io`;
- `ip-api.com`;
- `ipgeolocation.io`;
- `AbuseIPDB`.

Integrações de IPQualityScore, VirusTotal e Shodan estão preparadas no código como pontos de extensão, mas exigem chaves de API próprias.

## Segurança e uso responsável

Use este projeto apenas em endereços e sistemas que você possua ou esteja autorizado a analisar. O scan de portas verifica um conjunto limitado de portas comuns e pode gerar alertas em sistemas de segurança monitorados.

Os dados geográficos de um IP podem ser aproximados e não devem ser considerados uma localização física exata.
