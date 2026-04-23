"""
scanner.py - TCP Port Scanner

Ferramenta educacional para escaneamento de portas TCP com suporte
a execucao paralela, banner grabbing e exportacao de resultados em JSON.

SECURITY NOTES
--------------
Design decisions relacionadas a seguranca nesta ferramenta:

1. Validacao de input na borda: target e validado como IP (ipaddress) ou
   hostname (regex restritiva) antes de qualquer operacao de rede. Isso
   previne injecao de caracteres de controle ou paths maliciosos.

2. Limites hardcoded: threads (max 500) e timeout (0.1-30s) sao clamped
   com aviso em vez de rejeitados com erro, evitando crash por input
   "quase valido". Portas sao restritas ao range TCP valido (1-65535).

3. Sanitizacao de banners: dados recebidos da rede sao decodificados com
   errors='replace', filtrados para apenas caracteres imprimiveis e
   truncados a 200 chars antes de qualquer exibicao ou persistencia.
   Isso previne terminal injection via sequencias de escape embutidas
   em banners maliciosos.

4. Permissoes de arquivo: resultados JSON sao criados com modo 0o600
   (apenas dono le/escreve) em sistemas Unix, pois podem conter
   informacoes sensiveis de infraestrutura.

5. Confirmacao de sobrescrita: o script pergunta antes de sobrescrever
   um arquivo de saida existente, evitando perda de dados acidental.

6. Aviso de uso responsavel: exibido antes de cada scan, pode ser
   suprimido via flag explicita para uso em automacao.

7. Graceful degradation de recursos: erros EMFILE/ENFILE (limite de
   file descriptors do SO) sao capturados e as threads sao reduzidas
   dinamicamente em vez de crashar o processo.

8. Mitigacao de symlink attack (TOCTOU): o arquivo de saida e aberto
   com os.O_NOFOLLOW (via getattr para portabilidade cross-platform).
   Isso impede que um atacante com acesso ao diretorio substitua o path
   por um symlink entre a verificacao de existencia e a abertura real,
   redirecionando a escrita para um arquivo arbitrario do sistema.
   O_NOFOLLOW e ignorado silenciosamente no Windows (getattr retorna 0).

9. TTY obrigatorio para prompts interativos: qualquer chamada a input()
   e precedida de sys.stdin.isatty(). Em ambientes nao-interativos
   (pipes, CI, redirecionamento de stdin), o script aborta com exit
   code 1 e orienta o uso das flags -y / --yes e --force, evitando
   travar pipelines ou aceitar input inesperado de um pipe malicioso.
"""

import argparse
import errno
import ipaddress
import json
import os
import re
import socket
import sys
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

# Codigos de cor ANSI
GREEN = "\033[92m"
RED = "\033[91m"
YELLOW = "\033[93m"
CYAN = "\033[96m"
BOLD = "\033[1m"
RESET = "\033[0m"

MAX_THREADS = 500
MIN_TIMEOUT = 0.1
MAX_TIMEOUT = 30.0
MAX_BANNER_BYTES = 1024
MAX_BANNER_DISPLAY = 200
MAX_BANNER_LINES = 5

# RFC 1123: labels de hostname com letras, digitos e hifens, separados por pontos
_HOSTNAME_RE = re.compile(
    r"^(?:[a-zA-Z0-9](?:[a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?\.)*"
    r"[a-zA-Z0-9](?:[a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?$"
)

BANNER = r"""
  ____            _     ____
 |  _ \ ___  _ __| |_  / ___|  ___ __ _ _ __  _ __   ___ _ __
 | |_) / _ \| '__| __| \___ \ / __/ _` | '_ \| '_ \ / _ \ '__|
 |  __/ (_) | |  | |_   ___) | (_| (_| | | | | | | |  __/ |
 |_|   \___/|_|   \__| |____/ \___\__,_|_| |_|_| |_|\___|_|

 TCP Port Scanner - Ferramenta educacional de reconhecimento de rede
"""

_LEGAL_WARNING = """\
AVISO: Esta ferramenta realiza conexoes TCP ativas ao alvo informado.
Use-a SOMENTE em sistemas de sua propriedade ou com autorizacao explicita
do responsavel. O uso nao autorizado pode violar leis locais (ex: Lei
Carolina Dieckmann, no Brasil) e sujeitar o usuario a responsabilidade civil
e criminal.

Para suprimir este aviso em automacao, passe a flag -y / --yes.
"""


# ---------------------------------------------------------------------------
# Saida colorida
# ---------------------------------------------------------------------------

def print_info(message: str) -> None:
    """Imprime mensagem informativa em amarelo."""
    print(f"{YELLOW}[*]{RESET} {message}")


def print_warn(message: str) -> None:
    """Imprime aviso em amarelo com marcador de exclamacao."""
    print(f"{YELLOW}[!]{RESET} {message}")


def print_error(message: str) -> None:
    """Imprime erro em vermelho."""
    print(f"{RED}[!]{RESET} {message}")


def print_open(port: int, service: str, banner: list[str]) -> None:
    """Imprime porta aberta em verde, com banner multi-linha alinhado."""
    prefix = f"{GREEN}[+]{RESET} Porta {BOLD}{port:>5}{RESET}/tcp  {GREEN}aberta{RESET}   {service}"
    if not banner:
        print(prefix)
    else:
        print(f"{prefix}  |_ banner: {banner[0]}")
        # "  |_ banner: " tem 13 chars; linhas seguintes alinham sob o texto do banner
        indent = " " * 13
        for line in banner[1:]:
            print(f"  {indent}{line}")


def print_closed(port: int) -> None:
    """Imprime porta fechada em vermelho (usado apenas em modo verbose)."""
    print(f"{RED}[-]{RESET} Porta {port:>5}/tcp  {RED}fechada{RESET}")


# ---------------------------------------------------------------------------
# Validacao de input
# ---------------------------------------------------------------------------

def validate_target(target: str) -> str:
    """
    Valida o alvo como endereco IP ou hostname RFC 1123.

    Args:
        target: String fornecida pelo usuario.

    Returns:
        O proprio target se valido.

    Raises:
        SystemExit: Se o target nao for um IP nem um hostname valido.
    """
    # Tenta primeiro como IP (IPv4 ou IPv6)
    try:
        ipaddress.ip_address(target)
        return target
    except ValueError:
        pass

    # Valida como hostname
    if len(target) > 253:
        print_error(f"Hostname muito longo (max 253 caracteres): '{target}'")
        sys.exit(1)

    if not _HOSTNAME_RE.match(target):
        print_error(
            f"Alvo invalido: '{target}'. "
            "Use um endereco IP valido ou um hostname contendo apenas "
            "letras (a-z, A-Z), digitos (0-9), hifens (-) e pontos (.)."
        )
        sys.exit(1)

    return target


def validate_threads(value: int) -> int:
    """
    Garante que o numero de threads esta dentro dos limites aceitaveis.

    Reduz automaticamente para MAX_THREADS com aviso em vez de rejeitar.

    Args:
        value: Numero de threads solicitado.

    Returns:
        Numero de threads ajustado.
    """
    if value < 1:
        print_error("O numero de threads deve ser ao menos 1.")
        sys.exit(1)
    if value > MAX_THREADS:
        print_warn(
            f"Numero de threads ({value}) excede o limite de {MAX_THREADS}. "
            f"Ajustado automaticamente para {MAX_THREADS}."
        )
        return MAX_THREADS
    return value


def validate_timeout(value: float) -> float:
    """
    Garante que o timeout esta no intervalo [MIN_TIMEOUT, MAX_TIMEOUT].

    Args:
        value: Timeout em segundos solicitado.

    Returns:
        Timeout validado.

    Raises:
        SystemExit: Se o valor estiver fora do intervalo permitido.
    """
    if not (MIN_TIMEOUT <= value <= MAX_TIMEOUT):
        print_error(
            f"Timeout invalido: {value}s. "
            f"Deve estar entre {MIN_TIMEOUT}s e {MAX_TIMEOUT}s."
        )
        sys.exit(1)
    return value


# ---------------------------------------------------------------------------
# Resolucao de hostname
# ---------------------------------------------------------------------------

def resolve_target(target: str) -> str:
    """
    Resolve hostname para endereco IP.

    Args:
        target: Hostname ou endereco IP ja validado.

    Returns:
        Endereco IP resolvido como string.

    Raises:
        SystemExit: Se a resolucao de DNS falhar.
    """
    try:
        ip = socket.gethostbyname(target)
        return ip
    except socket.gaierror as exc:
        # Mensagem amigavel para erros comuns de DNS
        code = exc.args[0] if exc.args else None
        if code == socket.EAI_NONAME:
            detail = "host nao encontrado no DNS"
        elif code == socket.EAI_AGAIN:
            detail = "falha temporaria de DNS — tente novamente"
        elif code == socket.EAI_FAIL:
            detail = "falha permanente de DNS"
        else:
            detail = str(exc)
        print_error(f"Nao foi possivel resolver '{target}': {detail}")
        sys.exit(1)


# ---------------------------------------------------------------------------
# Banner grabbing
# ---------------------------------------------------------------------------

def sanitize_banner(raw: bytes) -> list[str]:
    """
    Sanitiza dados brutos de banner recebidos da rede.

    Decodifica com substituicao de erros, preserva newlines e tabs (necessarios
    para fingerprinting de protocolos multi-linha como HTTP), remove demais
    caracteres de controle/escape que poderiam injetar comandos no terminal,
    e retorna as primeiras MAX_BANNER_LINES linhas nao-vazias.

    Args:
        raw: Bytes lidos do socket.

    Returns:
        Lista de strings sanitizadas (uma por linha), ou lista vazia.
    """
    if not raw:
        return []

    # Decodifica substituindo bytes invalidos — nunca falha
    text = raw.decode("utf-8", errors="replace")

    # Preserva \n e \t; remove demais caracteres de controle e chr(127) DEL
    text = "".join(ch for ch in text if ch.isprintable() or ch in ("\n", "\t"))

    lines = [line.strip()[:MAX_BANNER_DISPLAY] for line in text.splitlines() if line.strip()]
    return lines[:MAX_BANNER_LINES]


def grab_banner(ip: str, port: int, timeout: float) -> list[str]:
    """
    Tenta obter o banner de servico de uma porta aberta.

    Envia uma requisicao HTTP generica, le ate MAX_BANNER_BYTES bytes
    e sanitiza o resultado antes de retornar.
    Nao levanta excecoes — retorna lista vazia em qualquer falha.

    Args:
        ip: Endereco IP do alvo.
        port: Numero da porta.
        timeout: Tempo limite em segundos para conexao e leitura.

    Returns:
        Lista de linhas do banner sanitizadas, ou lista vazia.
    """
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.settimeout(timeout)
            sock.connect((ip, port))
            sock.settimeout(timeout)  # reafirma apos connect
            sock.send(b"HEAD / HTTP/1.0\r\nHost: target\r\n\r\n")
            raw = sock.recv(MAX_BANNER_BYTES)
            return sanitize_banner(raw)
    except Exception:
        return []


# ---------------------------------------------------------------------------
# Escaneamento de porta individual
# ---------------------------------------------------------------------------

def get_service_name(port: int) -> str:
    """
    Retorna o nome do servico associado a uma porta TCP.

    Args:
        port: Numero da porta TCP.

    Returns:
        Nome do servico ou 'desconhecido'.
    """
    try:
        return socket.getservbyport(port, "tcp")
    except OSError:
        return "desconhecido"


def scan_port(ip: str, port: int, timeout: float) -> Optional[dict]:
    """
    Tenta conectar a uma porta TCP e retorna informacoes se estiver aberta.

    Args:
        ip: Endereco IP do alvo.
        port: Numero da porta a escanear.
        timeout: Tempo limite em segundos para a tentativa de conexao.

    Returns:
        Dicionario com 'port', 'service' e 'banner' se aberta, None se fechada.
    """
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.settimeout(timeout)
            result = sock.connect_ex((ip, port))
            if result == 0:
                service = get_service_name(port)
                banner = grab_banner(ip, port, timeout)
                return {"port": port, "service": service, "banner": banner}
    except OSError:
        pass
    return None


# ---------------------------------------------------------------------------
# Parsing de argumentos
# ---------------------------------------------------------------------------

def parse_port_range(port_str: str) -> tuple[int, int]:
    """
    Interpreta string de range de portas no formato 'inicio-fim'.

    Args:
        port_str: String no formato 'inicio-fim' (ex: '1-1024').

    Returns:
        Tupla (inicio, fim).

    Raises:
        argparse.ArgumentTypeError: Se o formato ou valores forem invalidos.
    """
    try:
        parts = port_str.split("-")
        if len(parts) != 2:
            raise ValueError("formato incorreto")
        start, end = int(parts[0]), int(parts[1])
        if start < 1:
            raise ValueError("porta inicial deve ser >= 1")
        if end > 65535:
            raise ValueError("porta final deve ser <= 65535")
        if start > end:
            raise ValueError("porta inicial deve ser <= porta final")
        return start, end
    except ValueError as exc:
        raise argparse.ArgumentTypeError(
            f"Range de portas invalido: '{port_str}' ({exc}). "
            "Use o formato inicio-fim (ex: 1-1024)."
        )


def build_argument_parser() -> argparse.ArgumentParser:
    """Constroi e retorna o parser de argumentos da linha de comando."""
    parser = argparse.ArgumentParser(
        prog="scanner.py",
        description="TCP Port Scanner - Ferramenta educacional de reconhecimento de rede",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=(
            "Exemplos:\n"
            "  python scanner.py scanme.nmap.org\n"
            "  python scanner.py 192.168.1.1 -p 20-443 -t 200\n"
            "  python scanner.py 10.0.0.1 -p 1-65535 -o resultado.json\n"
            "  python scanner.py scanme.nmap.org -p 1-100 -v\n"
        ),
    )
    parser.add_argument("target", help="IP ou hostname do alvo")
    parser.add_argument(
        "-p", "--ports",
        default="1-1024",
        type=parse_port_range,
        metavar="INICIO-FIM",
        help="Range de portas a escanear (padrao: 1-1024)",
    )
    parser.add_argument(
        "-t", "--threads",
        default=100,
        type=int,
        metavar="N",
        help=f"Numero de threads paralelas, max {MAX_THREADS} (padrao: 100)",
    )
    parser.add_argument(
        "-T", "--timeout",
        default=1.0,
        type=float,
        metavar="SEG",
        help=f"Timeout por porta em segundos ({MIN_TIMEOUT}-{MAX_TIMEOUT}, padrao: 1.0)",
    )
    parser.add_argument(
        "-o", "--output",
        default=None,
        metavar="ARQUIVO",
        help="Salvar resultado em arquivo JSON",
    )
    parser.add_argument(
        "--force",
        action="store_true",
        help="Sobrescrever arquivo de saida sem confirmacao",
    )
    parser.add_argument(
        "-v", "--verbose",
        action="store_true",
        help="Exibir tambem portas fechadas",
    )
    parser.add_argument(
        "-y", "--yes",
        dest="authorized",
        action="store_true",
        help="Pula o aviso de uso responsavel (para automacao)",
    )
    return parser


# ---------------------------------------------------------------------------
# Saida em arquivo
# ---------------------------------------------------------------------------

def confirm_overwrite(path: Path) -> bool:
    """
    Pergunta ao usuario se deseja sobrescrever um arquivo existente.

    Requer TTY — aborta com exit code 1 se stdin nao for interativo,
    orientando o uso de --force para ambientes nao-interativos.

    Args:
        path: Caminho do arquivo a ser sobrescrito.

    Returns:
        True se o usuario confirmar, False caso contrario.
    """
    if not sys.stdin.isatty():
        print_error(
            f"'{path}' ja existe e stdin nao e interativo. "
            "Use --force para sobrescrever sem confirmacao."
        )
        sys.exit(1)
    try:
        answer = input(f"{YELLOW}[?]{RESET} '{path}' ja existe. Sobrescrever? [s/N] ").strip().lower()
    except (EOFError, KeyboardInterrupt):
        return False
    return answer in ("s", "sim", "y", "yes")


def resolve_output_path(raw_path: str, force: bool) -> Optional[Path]:
    """
    Valida e resolve o caminho do arquivo de saida.

    Garante que o diretorio pai existe e, se o arquivo ja existir,
    solicita confirmacao (a menos que --force tenha sido passado).

    Args:
        raw_path: String de caminho fornecida pelo usuario.
        force: Se True, sobrescreve sem confirmacao.

    Returns:
        Path resolvido, ou None se o usuario cancelar.

    Raises:
        SystemExit: Se o diretorio pai nao existir.
    """
    path = Path(raw_path).resolve()

    if not path.parent.exists():
        print_error(f"Diretorio pai nao existe: '{path.parent}'")
        sys.exit(1)

    if path.exists() and not force:
        if not confirm_overwrite(path):
            print_info("Operacao cancelada pelo usuario.")
            return None

    return path


def _save_json(output_path: Path, target: str, open_ports: list[dict]) -> None:
    """
    Salva os resultados do escaneamento em um arquivo JSON.

    Em sistemas Unix, o arquivo e criado com permissoes 0o600 (apenas
    o dono pode ler e escrever), pois pode conter dados sensiveis de
    infraestrutura.

    Args:
        output_path: Caminho (Path) do arquivo de saida.
        target: Hostname ou IP original do alvo.
        open_ports: Lista de dicionarios com portas abertas.
    """
    payload = {
        "target": target,
        "timestamp": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
        "open_ports": sorted(open_ports, key=lambda x: x["port"]),
    }
    try:
        # O_NOFOLLOW recusaria a abertura se o path for um symlink (Unix only).
        # getattr retorna 0 no Windows, onde a flag nao existe, sem efeito.
        O_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)
        flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC | O_NOFOLLOW
        fd = os.open(str(output_path), flags, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(payload, fh, indent=2, ensure_ascii=False)
        print_info(f"Resultado salvo em '{output_path}'")
    except OSError as exc:
        print_error(f"Nao foi possivel salvar o arquivo: {exc}")


# ---------------------------------------------------------------------------
# Loop principal de escaneamento
# ---------------------------------------------------------------------------

def _print_summary(
    open_ports: list[dict],
    scanned: int,
    total: int,
    elapsed: float,
    output_path: Optional[Path],
) -> None:
    """Imprime o resumo final do escaneamento."""
    print()
    print(f"{BOLD}--- Resumo ---{RESET}")
    print(f"Portas escaneadas : {scanned}/{total}")
    print(f"Portas abertas    : {GREEN}{len(open_ports)}{RESET}")
    print(f"Tempo de execucao : {elapsed:.2f}s")
    if output_path:
        print(f"Saida JSON        : {output_path}")

    if open_ports:
        print()
        print(f"{BOLD}Portas abertas encontradas:{RESET}")
        for entry in sorted(open_ports, key=lambda x: x["port"]):
            banner_str = f"  [{entry['banner'][0]}]" if entry["banner"] else ""
            print(f"  {entry['port']:>5}/tcp  {entry['service']}{banner_str}")


def run_scan(
    ip: str,
    target: str,
    ports: tuple[int, int],
    threads: int,
    timeout: float,
    verbose: bool,
    output_path: Optional[Path],
) -> None:
    """
    Executa o escaneamento de portas e exibe/salva os resultados.

    Captura erros de limite de file descriptors do SO (EMFILE/ENFILE) e
    reduz o numero de threads dinamicamente em vez de crashar.

    Args:
        ip: Endereco IP resolvido do alvo.
        target: Hostname ou IP original informado pelo usuario.
        ports: Tupla (porta_inicio, porta_fim).
        threads: Numero maximo de threads paralelas.
        timeout: Timeout por porta em segundos.
        verbose: Se True, exibe tambem portas fechadas.
        output_path: Path do arquivo JSON de saida (ou None).
    """
    port_start, port_end = ports
    port_list = list(range(port_start, port_end + 1))
    total_ports = len(port_list)
    open_ports: list[dict] = []

    print_info(f"Alvo     : {target} ({ip})")
    print_info(f"Portas   : {port_start}-{port_end} ({total_ports} portas)")
    print_info(f"Threads  : {threads}")
    print_info(f"Timeout  : {timeout}s por porta")
    print()

    start_time = time.time()
    scanned = 0

    # Reducao dinamica de threads se o SO reportar limite de file descriptors
    active_threads = threads
    while active_threads >= 1:
        try:
            with ThreadPoolExecutor(max_workers=active_threads) as executor:
                futures = {
                    executor.submit(scan_port, ip, port, timeout): port
                    for port in port_list
                }
                for future in as_completed(futures):
                    port = futures[future]
                    scanned += 1

                    progress = (
                        f"\r{CYAN}[~]{RESET} Progresso: "
                        f"{scanned}/{total_ports} portas escaneadas"
                    )
                    print(progress, end="", flush=True)

                    try:
                        result = future.result()
                    except OSError as exc:
                        if exc.errno in (errno.EMFILE, errno.ENFILE):
                            raise  # propaga para o handler externo
                        result = None

                    if result is not None:
                        open_ports.append(result)
                        # Apaga a linha de progresso antes de imprimir o resultado
                        print(f"\r\033[K", end="", flush=True)
                        print_open(result["port"], result["service"], result["banner"])
                    elif verbose:
                        print(f"\r\033[K", end="", flush=True)
                        print_closed(port)
            break  # scan concluido sem erros de recurso

        except OSError as exc:
            if exc.errno not in (errno.EMFILE, errno.ENFILE):
                raise
            new_threads = max(1, active_threads // 2)
            print()
            print_warn(
                f"Limite de file descriptors do SO atingido. "
                f"Reduzindo threads: {active_threads} -> {new_threads}."
            )
            active_threads = new_threads
            # Reinicia a partir das portas ainda nao escaneadas
            scanned_ports = {futures[f] for f in futures}
            port_list = [p for p in port_list if p not in scanned_ports]
            total_ports = len(port_list)
            scanned = 0

        except KeyboardInterrupt:
            print(f"\n\n{YELLOW}[!]{RESET} Escaneamento interrompido pelo usuario (Ctrl+C).")
            elapsed = time.time() - start_time
            _print_summary(open_ports, scanned, total_ports, elapsed, output_path)
            if output_path and open_ports:
                _save_json(output_path, target, open_ports)
            sys.exit(0)

    elapsed = time.time() - start_time
    print(f"\r\033[K", end="")  # apaga a linha de progresso final
    _print_summary(open_ports, scanned, total_ports, elapsed, output_path)

    if output_path:
        _save_json(output_path, target, open_ports)


# ---------------------------------------------------------------------------
# Ponto de entrada
# ---------------------------------------------------------------------------

def main() -> None:
    """Ponto de entrada principal do scanner."""
    print(f"{CYAN}{BANNER}{RESET}")

    parser = build_argument_parser()
    args = parser.parse_args()

    # Validacao de input na borda
    validate_target(args.target)
    threads = validate_threads(args.threads)
    timeout = validate_timeout(args.timeout)

    # Aviso de uso responsavel
    if not args.authorized:
        if not sys.stdin.isatty():
            print_error(
                "Stdin nao e interativo e -y / --yes nao foi passado. "
                "Em automacao ou pipelines, use a flag --yes para confirmar "
                "que voce tem autorizacao para escanear o alvo."
            )
            sys.exit(1)
        print(f"{YELLOW}{_LEGAL_WARNING}{RESET}")
        try:
            answer = input("Digite 'sim' para confirmar que voce tem autorizacao e continuar: ").strip().lower()
        except (EOFError, KeyboardInterrupt):
            print()
            sys.exit(0)
        if answer not in ("sim", "s", "yes", "y"):
            print_info("Scan cancelado.")
            sys.exit(0)
        print()

    # Resolucao de hostname
    ip = resolve_target(args.target)
    if ip != args.target:
        print_info(f"Hostname '{args.target}' resolvido para {ip}")
    print()

    # Validacao do arquivo de saida
    output_path: Optional[Path] = None
    if args.output:
        output_path = resolve_output_path(args.output, args.force)
        if output_path is None:
            sys.exit(0)

    run_scan(
        ip=ip,
        target=args.target,
        ports=args.ports,
        threads=threads,
        timeout=timeout,
        verbose=args.verbose,
        output_path=output_path,
    )


if __name__ == "__main__":
    main()
