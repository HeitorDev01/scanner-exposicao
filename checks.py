"""
checks.py

Fase 2 do projeto: checagens que encontram problemas REAIS de
configuracao, sem depender do que o Shodan ja catalogou.

Tres grupos de checagem:
1. Certificado SSL/TLS  - expirado, invalido, perto de vencer
2. Headers de seguranca - HSTS, CSP, X-Frame-Options etc.
3. E-mail (SPF/DMARC)   - protecao contra falsificacao do dominio

Cada checagem devolve "achados" (dicionarios) com gravidade,
explicacao em portugues simples e como corrigir.

Por que o codigo esta dividido em dois tipos de funcao:
- coletar_*  -> falam com a internet (certificado, DNS)
- analisar_* -> so recebem dados e decidem o que e problema

Essa separacao permite testar toda a logica de decisao sem internet.

Sobre autorizacao: estas checagens usam o mesmo tipo de acesso que um
navegador ou um servidor de e-mail ja fazem (abrir a pagina HTTPS e
consultar DNS publico). Nao e varredura de portas nem tentativa de
exploracao.
"""
import re
import socket
import ssl
import time

import dns.exception
import dns.resolver

ORDEM_GRAVIDADE = {"ALTA": 0, "MEDIA": 1, "BAIXA": 2, "INFO": 3}

def _achado(gravidade, titulo, o_que_e, por_que_importa, como_corrigir):
    """Monta um achado no formato padrao usado pelo relatorio."""
    return {
        "gravidade": gravidade,
        "titulo": titulo,
        "o_que_e": o_que_e,
        "por_que_importa": por_que_importa,
        "como_corrigir": como_corrigir,
    }


# ----------------------------------------------------------------------
# 1. CERTIFICADO SSL/TLS
# ----------------------------------------------------------------------

def coletar_info_certificado(dominio: str, porta: int = 443, timeout: int = 8) -> dict:
    """
    Abre uma conexao HTTPS normal e le o certificado do servidor.

    O campo "status" resume o que aconteceu:
      - "ok"                   conectou e o certificado e valido
      - "certificado_invalido" conectou, mas o certificado tem problema
      - "tls_falhou"           o servidor recusou a negociacao segura
      - "indisponivel"         nao conseguiu nem conectar na porta
    """
    info = {
        "status": "indisponivel",
        "dias_restantes": None,
        "expira_em": None,
        "tls_versao": None,
        "erro": None,
    }
    contexto = ssl.create_default_context()

    try:
        with socket.create_connection((dominio, porta), timeout=timeout) as sock:
            with contexto.wrap_socket(sock, server_hostname=dominio) as ssock:
                cert = ssock.getpeercert()
                info["tls_versao"] = ssock.version()

        expira = ssl.cert_time_to_seconds(cert["notAfter"])
        info["status"] = "ok"
        info["expira_em"] = time.strftime("%d/%m/%Y", time.localtime(expira))
        info["dias_restantes"] = int((expira - time.time()) // 86400)

    except ssl.SSLCertVerificationError as erro:
        # precisa vir ANTES do SSLError generico (e um caso particular dele)
        info["status"] = "certificado_invalido"
        info["erro"] = erro.verify_message or str(erro)
    except ssl.SSLError as erro:
        info["status"] = "tls_falhou"
        info["erro"] = str(erro)
    except OSError as erro:
        # timeout, conexao recusada, DNS que nao resolve...
        info["erro"] = str(erro)

    return info