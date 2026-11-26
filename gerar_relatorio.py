"""
gerar_relatorio.py

Passo 4 do projeto: junta o que os tres modulos anteriores fazem
(subdomain_finder, http_info, translator) e gera um relatorio em
PDF, em portugues simples, pronto pra entregar pro dono do site.
"""


import socket
from xml.sax.saxutils import escape

from reportlab.lib.pagesizes import A4
from reportlab.platypus import (
    SimpleDocTemplate,
    Paragraph,
    Spacer,
    Table,
    TableStyle,
    KeepTogether,
)
from reportlab.lib.styles import getSampleStyleSheet
from reportlab.lib import colors
from reportlab.lib.units import cm
import requests

from subdomain_finder import find_subdomains
from http_info import resolve_ip, get_http_headers, get_internetdb_info
from translator import explicar_porta, traduzir_cves
from active_scan import verificar_portas
from checks import executar_checagens

# cor de cada nivel de gravidade no relatorio
CORES_GRAVIDADE = {
    "ALTA": "#c0392b",
    "MEDIA": "#d35400",
    "BAIXA": "#9a7d0a",
    "INFO": "#2c3e50",
}

def coletar_dados(dominio: str, autorizado_para_scan_ativo: bool = False) -> dict:
    """
    Roda os modulos anteriores e junta tudo num dicionario so.

    Se alguma parte falhar (por exemplo o site estiver fora do ar,
    ou o Shodan nao responder), o programa nao trava - so registra
    que aquela parte especifica nao pode ser verificada e segue
    com o resto. Um relatorio parcial e melhor que nenhum relatorio.

    Args:
        dominio: o dominio a verificar
        autorizado_para_scan_ativo: so faz a checagem ativa de portas
            (active_scan.py) se isso for True - essa parte manda
            trafego real pro alvo, entao exige confirmacao explicita.
    """
    print("Buscando subdominios...")
    try:
        subdominios = find_subdomains(dominio)
    except requests.exceptions.RequestException as erro:
        print(f"  Nao consegui buscar subdominios: {erro}")
        subdominios = []

    print("Resolvendo IP...")
    try:
        ip = resolve_ip(dominio)
    except socket.gaierror as erro:
        print(f"  Nao consegui resolver o IP: {erro}")
        ip = None

    print("Buscando headers HTTP...")
    headers = get_http_headers(dominio)  # ja devolve {} sozinho se falhar
    if not headers:
        print("  O site nao respondeu (nem HTTPS nem HTTP) ou nao expos headers.")

    print("Rodando checagens de seguranca (certificado, headers, e-mail)...")
    achados = executar_checagens(dominio, headers)

    portas_passivas = []
    cves_brutos = []
    if ip:
        print("Consultando Shodan InternetDB...")
        try:
            info = get_internetdb_info(ip)
            portas_passivas = info.get("ports", [])
            cves_brutos = info.get("vulns", [])
        except requests.exceptions.RequestException as erro:
            print(f"  Nao consegui consultar o InternetDB: {erro}")

    portas_ativas = []
    if ip and autorizado_para_scan_ativo:
        print("Verificando portas comuns ativamente (autorizado)...")
        portas_ativas = verificar_portas(ip)
    elif ip and not autorizado_para_scan_ativo:
        print("  Scan ativo pulado (sem autorizacao confirmada) - usando so dados passivos.")

    # junta as duas fontes sem duplicar
    portas = sorted(set(portas_passivas) | set(portas_ativas))

    cves_traduzidos = []
    if cves_brutos:
        print(f"Traduzindo {len(cves_brutos)} CVE(s) encontrado(s) (pode demorar um pouco)...")
        cves_traduzidos = traduzir_cves(cves_brutos)

    return {
        "dominio": dominio,
        "ip": ip if ip else "nao identificado",
        "subdominios": subdominios,
        "server_header": headers.get("Server", "nao informado"),
        "portas": portas,
        "cves": cves_traduzidos,
        "achados": achados,
    }

def gerar_pdf(dados: dict, caminho_saida: str) -> None:
    """Gera o PDF com os dados coletados sobre o dominio."""
    doc = SimpleDocTemplate(
        caminho_saida, pagesize=A4, topMargin=2 * cm, bottomMargin=2 * cm
    )
    styles = getSampleStyleSheet()
    story = []

    # --- Titulo ---
    story.append(Paragraph(f"Relatorio de Exposicao - {dados['dominio']}", styles["Title"]))
    story.append(Spacer(1, 12))

    # --- Resumo ---
    achados = dados.get("achados", [])
    contagem = {g: 0 for g in CORES_GRAVIDADE}
    for a in achados:
        contagem[a["gravidade"]] += 1

    story.append(Paragraph("Resumo", styles["Heading2"]))
    resumo = (
        f"IP encontrado: {escape(str(dados['ip']))}<br/>"
        f"Servidor identificado: {escape(str(dados['server_header']))}<br/>"
        f"Subdominios encontrados: {len(dados['subdominios'])}<br/>"
        f"Portas abertas conhecidas: {len(dados['portas'])}<br/>"
        f"Vulnerabilidades conhecidas (CVE): {len(dados['cves'])}<br/>"
        f"Achados de seguranca: {len(achados)} "
        f"({contagem['ALTA']} alta, {contagem['MEDIA']} media, "
        f"{contagem['BAIXA']} baixa)"
    )
    story.append(Paragraph(resumo, styles["Normal"]))
    story.append(Spacer(1, 12))

    # --- Achados de seguranca (checks.py) ---
    story.append(Paragraph("Achados de seguranca", styles["Heading2"]))
    if achados:
        for a in achados:
            cor = CORES_GRAVIDADE[a["gravidade"]]
            bloco = [
                Paragraph(
                    f'<font color="{cor}"><b>[{a["gravidade"]}]</b></font> '
                    f'<b>{escape(a["titulo"])}</b>',
                    styles["Normal"],
                ),
                Paragraph(f"<b>O que e:</b> {escape(a['o_que_e'])}", styles["Normal"]),
                Paragraph(
                    f"<b>Por que importa:</b> {escape(a['por_que_importa'])}",
                    styles["Normal"],
                ),
                Paragraph(
                    f"<b>Como corrigir:</b> {escape(a['como_corrigir'])}",
                    styles["Normal"],
                ),
                Spacer(1, 10),
            ]
            story.append(KeepTogether(bloco))
    else:
        story.append(
            Paragraph(
                "Nenhum problema foi encontrado nas checagens realizadas "
                "(certificado SSL, headers de seguranca, SPF e DMARC). "
                "Isso nao cobre todos os tipos de falha possiveis.",
                styles["Normal"],
            )
        )
        story.append(Spacer(1, 8))

    # --- Portas ---
    if dados["portas"]:
        story.append(Paragraph("Portas abertas", styles["Heading2"]))
        linhas = [["Porta", "O que significa"]]
        for porta in dados["portas"]:
            linhas.append([str(porta), explicar_porta(porta)])
        tabela = Table(linhas, colWidths=[3 * cm, 12 * cm])
        tabela.setStyle(
            TableStyle(
                [
                    ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#2c3e50")),
                    ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                    ("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
                    ("FONTSIZE", (0, 0), (-1, -1), 9),
                    ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ]
            )
        )
        story.append(tabela)
        story.append(Spacer(1, 12))

    # --- CVEs ---
    story.append(Paragraph("Vulnerabilidades encontradas", styles["Heading2"]))
    if dados["cves"]:
        for cve in dados["cves"]:
            texto = (
                f"<b>{escape(cve['id'])}</b> (gravidade: {escape(cve['gravidade'])})"
                f"<br/>{escape(cve['descricao'])}"
            )
            story.append(Paragraph(texto, styles["Normal"]))
            story.append(Spacer(1, 8))
    else:
        story.append(
            Paragraph(
                "Nenhuma vulnerabilidade foi encontrada nas bases publicas consultadas "
                "(Shodan InternetDB). Isso NAO significa que o site esteja livre de "
                "falhas - significa apenas que nao havia registro publico disponivel "
                "no momento da consulta. Recomenda-se uma analise mais aprofundada "
                "para confirmacao.",
                styles["Normal"],
            )
        )
        story.append(Spacer(1, 8))

    # --- Subdominios (amostra, pra nao estourar o relatorio) ---
    if dados["subdominios"]:
        story.append(Paragraph("Subdominios encontrados (amostra)", styles["Heading2"]))
        amostra = ", ".join(dados["subdominios"][:20])
        if len(dados["subdominios"]) > 20:
            amostra += f" ... e mais {len(dados['subdominios']) - 20}"
        story.append(Paragraph(amostra, styles["Normal"]))

    doc.build(story)
    print(f"\nRelatorio salvo em: {caminho_saida}")



def normalizar_dominio(entrada: str) -> str:
    """
    Limpa a entrada da pessoa pra extrair so o dominio.

    Aceita que alguem cole a URL inteira (com https://, barra no
    final, caminho depois etc.) e devolve so o dominio puro, que e
    o que os outros modulos esperam receber. Ex:
      "https://www.exemplo.com.br/pagina" -> "www.exemplo.com.br"
    """
    dominio = entrada.strip()

    if "://" in dominio:
        dominio = dominio.split("://", 1)[1]

    dominio = dominio.split("/")[0]  # remove qualquer caminho depois da barra

    return dominio.strip().lower()


if __name__ == "__main__":
    entrada_usuario = input("Digite o dominio (ex: example.com): ")
    dominio_alvo = normalizar_dominio(entrada_usuario)

    if dominio_alvo != entrada_usuario.strip().lower():
        print(f"(usando '{dominio_alvo}' como dominio)")

    resposta = (
        input(
            "\nVoce confirma que tem autorizacao para verificar portas "
            "deste dominio ativamente? (sim/nao): "
        )
        .strip()
        .lower()
    )
    autorizado = resposta == "sim"

    if not autorizado:
        print("Sem autorizacao confirmada - o relatorio vai usar so dados passivos (Shodan).\n")
    else:
        print()

    dados_coletados = coletar_dados(dominio_alvo, autorizado_para_scan_ativo=autorizado)
    nome_arquivo = f"relatorio_{dominio_alvo.replace('.', '_')}.pdf"
    gerar_pdf(dados_coletados, nome_arquivo)
