# port-scanner

Scanner de portas TCP escrito em Python puro, sem dependências externas.

![Python](https://img.shields.io/badge/python-3.10%2B-blue)
![License](https://img.shields.io/badge/license-MIT-green)
![Status](https://img.shields.io/badge/status-active-brightgreen)

---

## Sobre o projeto

Port Scanner é uma ferramenta de reconhecimento de rede desenvolvida com fins exclusivamente educacionais. O objetivo é demonstrar, de forma prática, como funciona o escaneamento de portas TCP em nível de código: desde a resolução de hostname até a tentativa de identificação de serviços via banner grabbing.

O projeto foi construído usando apenas a biblioteca padrão do Python 3.10+, sem nenhuma dependência externa. Isso o torna um exemplo didático completo de como conceitos fundamentais de redes podem ser implementados com recursos mínimos.

Em termos de conhecimento técnico, o projeto demonstra domínio de: sockets TCP e o three-way handshake, concorrência com `ThreadPoolExecutor`, argumentos de linha de comando com `argparse`, saída formatada com códigos ANSI e exportação estruturada de dados em JSON.

---

## Aviso Legal

> **Este projeto é destinado exclusivamente a fins educacionais e de estudo.**
>
> Utilize esta ferramenta **somente em sistemas de sua propriedade ou em sistemas para os quais você possui autorização explícita e por escrito** do proprietário ou administrador responsável.
>
> Realizar escaneamento de portas sem autorização pode configurar crime de acesso não autorizado a sistemas informáticos, conforme a **Lei n. 12.737/2012 (Lei Carolina Dieckmann)** no Brasil e legislações equivalentes em outros países.
>
> O autor não se responsabiliza por qualquer uso indevido desta ferramenta.

---

## Funcionalidades

- Escaneamento de portas TCP em range configurável (ex: 1-1024, 1-65535)
- Execução paralela com número de threads configurável (max 500, limitado automaticamente com aviso)
- Validação rigorosa de input: target validado como IP (`ipaddress`) ou hostname (regex RFC 1123), threads e timeout com limites hardcoded
- Resolução automática de hostname para IP com mensagens de erro amigáveis para falhas de DNS
- Identificação de serviços conhecidos via `socket.getservbyport`
- Banner grabbing multi-linha com sanitização seletiva de caracteres de controle
- Saída colorida no terminal com códigos ANSI 
- Modo verbose para exibir portas fechadas
- Exportação de resultados em JSON com timestamp
- Confirmação interativa antes de sobrescrever arquivo de saída existente (`--force` para pular)
- Aviso de uso responsável com confirmação obrigatória antes de cada scan (`-y` / `--yes` para automação)
- Redução automática de threads se o limite de file descriptors do SO for atingido
- Tratamento de interrupção por Ctrl+C
- Banner ASCII no início da execução

---

## Requisitos

- Python 3.10 ou superior
- Nenhuma dependência externa

---

## Instalação

```bash
git clone https://github.com/lucasminhoto/port-scanner.git
cd port-scanner
```

Nenhuma instalação adicional é necessária. O projeto usa apenas bibliotecas nativas do Python.

---

## Uso

**Scan básico (portas 1-1024) em alvo público autorizado para testes:**

```bash
python scanner.py scanme.nmap.org
```

**Scan com range de portas customizado:**

```bash
python scanner.py scanme.nmap.org -p 20-443
```

**Scan com mais threads e timeout reduzido (mais rápido, menos preciso em redes lentas):**

```bash
python scanner.py 192.168.1.1 -p 1-1024 -t 200 -T 0.5
```

**Scan salvando resultado em arquivo JSON:**

```bash
python scanner.py scanme.nmap.org -p 1-1024 -o resultado.json
```

**Scan em modo verbose (exibe também portas fechadas):**

```bash
python scanner.py scanme.nmap.org -p 1-100 -v
```

**Scan em automação/CI (sem prompt interativo):**

```bash
python scanner.py scanme.nmap.org -p 1-1024 -y -o resultado.json --force
```

**Todas as opções disponíveis:**

```
usage: scanner.py [-h] [-p INICIO-FIM] [-t N] [-T SEG] [-o ARQUIVO] [--force] [-v]
                  [-y] target

argumentos posicionais:
  target                        IP ou hostname do alvo

opções:
  -h, --help                    exibe esta ajuda
  -p INICIO-FIM                 range de portas (padrão: 1-1024)
  -t N                          número de threads, max 500 (padrão: 100)
  -T SEG                        timeout por porta em segundos, 0.1-30 (padrão: 1.0)
  -o ARQUIVO                    salvar resultado em arquivo JSON
  --force                       sobrescrever arquivo de saída sem confirmação
  -v, --verbose                 exibir também portas fechadas
  -y, --yes                     pula o aviso de uso responsável (para automação)
```

---

## Exemplo de saída

```
  ____            _     ____
 |  _ \ ___  _ __| |_  / ___|  ___ __ _ _ __  _ __   ___ _ __
 | |_) / _ \| '__| __| \___ \ / __/ _` | '_ \| '_ \ / _ \ '__|
 |  __/ (_) | |  | |_   ___) | (_| (_| | | | | | | |  __/ |
 |_|   \___/|_|   \__| |____/ \___\__,_|_| |_|_| |_|\___|_|

 TCP Port Scanner - Ferramenta educacional de reconhecimento de rede

[*] Hostname 'scanme.nmap.org' resolvido para 45.33.32.156
[*] Alvo     : scanme.nmap.org (45.33.32.156)
[*] Portas   : 20-100 (81 portas)
[*] Threads  : 100
[*] Timeout  : 1.0s por porta

[+] Porta    22/tcp  aberta   ssh  |_ banner: SSH-2.0-OpenSSH_6.6.1p1 Ubuntu-2ubuntu2.13
[+] Porta    80/tcp  aberta   http  |_ banner: HTTP/1.1 200 OK
               Date: Wed, 22 Apr 2026 23:55:40 GMT
               Server: Apache/2.4.7 (Ubuntu)
               Accept-Ranges: bytes
               Vary: Accept-Encoding

--- Resumo ---
Portas escaneadas : 81/81
Portas abertas    : 2
Tempo de execucao : 1.03s
Saida JSON        : resultado.json

Portas abertas encontradas:
     22/tcp  ssh  [SSH-2.0-OpenSSH_6.6.1p1 Ubuntu-2ubuntu2.13]
     80/tcp  http  [HTTP/1.1 200 OK]
```

### Formato do JSON exportado

Quando a flag `-o` é usada, o scanner salva os resultados em JSON estruturado. O campo `banner` é uma lista de strings (uma por linha) para preservar a estrutura multi-linha de protocolos como HTTP:

```json
{
  "target": "scanme.nmap.org",
  "timestamp": "2026-04-22T23:55:40.483178Z",
  "open_ports": [
    {
      "port": 22,
      "service": "ssh",
      "banner": [
        "SSH-2.0-OpenSSH_6.6.1p1 Ubuntu-2ubuntu2.13"
      ]
    },
    {
      "port": 80,
      "service": "http",
      "banner": [
        "HTTP/1.1 200 OK",
        "Date: Wed, 22 Apr 2026 23:55:40 GMT",
        "Server: Apache/2.4.7 (Ubuntu)",
        "Accept-Ranges: bytes",
        "Vary: Accept-Encoding"
      ]
    }
  ]
}
```

---

## Estrutura do projeto

```
port-scanner/
|-- scanner.py        # Código principal do scanner
|-- requirements.txt  # Sem dependências externas
|-- .gitignore        # Arquivos ignorados pelo Git
|-- LICENSE           # Licença MIT
|-- README.md         # Este arquivo
```

---

## Próximas Funcionalidades

- Suporte a escaneamento UDP
- Detecção de versão de serviço (service version detection)
- Exportação de resultados em formato XML (compatível com Nmap)
- Modo de varredura stealth com SYN scan (requer raw sockets / root)
- Integração com a API do Shodan para enriquecimento de dados
- Suporte a múltiplos alvos (lista de IPs em arquivo)
- Cálculo de estimativa de tempo restante durante o progresso

---

## Segurança

Decisões de design defensivo implementadas no código:

- **Validação de input na borda:** target rejeitado se não passar por `ipaddress.ip_address()` nem por regex RFC 1123. Threads e timeout com limites hardcoded e clamping automático.
- **Sanitização de banners:** dados recebidos da rede são decodificados com `errors='replace'`, filtrados para caracteres imprimíveis preservando quebras de linha e tabs, e cada linha é truncada a 200 chars. Previne terminal injection via sequências de escape em banners maliciosos, mantendo a fidelidade estrutural de protocolos multi-linha.
- **Permissões restritivas de arquivo:** resultados JSON são criados com modo `0o600` via `os.open`, garantindo que apenas o dono possa ler e escrever o arquivo em sistemas Unix.
- **Mitigação de symlink attack (TOCTOU):** `os.O_NOFOLLOW` é adicionado nas flags de abertura do arquivo de saída. Impede que um atacante substitua o path por symlink entre a verificação de existência e a escrita real. Ignorado no Windows via `getattr(os, 'O_NOFOLLOW', 0)`.
- **TTY obrigatório para prompts:** `sys.stdin.isatty()` é verificado antes de qualquer `input()`. Em pipes, CI ou automação sem a flag correta, o script aborta com exit code 1 em vez de travar ou aceitar input inesperado.
- **Graceful degradation de recursos:** erros `EMFILE`/`ENFILE` (limite de file descriptors do SO) reduzem as threads pela metade dinamicamente em vez de crashar.

---

## Aprendizados

**Sockets e TCP:** A comunicação TCP se baseia no three-way handshake (SYN, SYN-ACK, ACK). O método `connect_ex` do módulo `socket` permite testar se uma porta está aberta sem lançar exceção, retornando `0` em caso de sucesso e um código de erro caso contrário.

**Concorrência:** O uso de `ThreadPoolExecutor` com `as_completed` permite escalar o escaneamento para centenas de portas em paralelo. Para esta carga de trabalho (I/O bound), threads são mais adequadas que processos (`multiprocessing`), pois o gargalo está na espera de resposta de rede, não em CPU.

**Banner grabbing:** Muitos serviços retornam uma identificação (banner) logo após a conexão ou em resposta a uma requisição simples. Capturar esses banners permite identificar versões de software sem precisar de ferramentas especializadas, e é uma técnica básica de fingerprinting.

**Códigos ANSI:** É possível colorir a saída de terminal usando sequências de escape ANSI puras, sem dependências externas como `colorama` ou `rich`. Isso mantém o projeto completamente standalone.

---

## Licença

Distribuído sob a licença MIT. Veja o arquivo [LICENSE](LICENSE) para mais detalhes.

---

## Autor

**Lucas Minhoto Massafelli**

- GitHub: [github.com/lucasminhoto](https://github.com/lucasminhoto)

